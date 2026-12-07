package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentalon/opentalon/pkg/plugin"
	"github.com/opentalon/tln-language/pkg/tln"
)

// The policy rules a deployment would keep in rules_dir, one per file. The
// override of "No deletes" lives in another file than the rule it defeats.
var policyRules = map[string]string{
	"payments": `
rule "Large payments" {
  for records where type == "tool_call" and attr "tool.name" == "bank.pay" and attr "arg.amount" > 1000
  block "bank.pay"
  reason "payment of {attr.arg.amount} is over 1000"
}

rule "Trial payments need approval" {
  for records where type == "tool_call" and attr "tool.name" == "bank.pay" and attr "actor.group" == "trial"
  requires approval from role "finance"
}
`,
	"deletes": `
rule "No deletes" {
  for records where type == "tool_call" and attr "tool.action" == "delete"
  block "delete"
  reason "deletes are not allowed"
  priority LOW
}
`,
	"admins": `
strict rule "Admins may delete" {
  for records where type == "tool_call" and attr "tool.action" == "delete" and attr "actor.group" == "admin"
  overrides "No deletes"
  allow "delete"
  priority HIGH
}
`,
	"leaks": `
rule "No secrets in results" {
  for records where type == "tool_call" and attr "check.stage" == "post" and has attr "result.secret"
  block "result"
  reason "the result carries a secret"
}
`,
}

func policyHandler(t *testing.T, rules map[string]string) *handler {
	t.Helper()
	dir := t.TempDir()
	for name, src := range rules {
		if err := os.WriteFile(filepath.Join(dir, name+".tln"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &handler{cfg: config{RulesDir: dir}}
}

// callFacts builds a call record the way OpenTalon's internal/policyfacts does.
func callFacts(attrs map[string]any) string {
	facts := []evalFact{{RecordID: "1", Attribute: ":record/type", Value: "tool_call"}}
	for k, v := range attrs {
		facts = append(facts, evalFact{RecordID: "1", Attribute: ":attr/" + k, Value: v})
	}
	b, _ := json.Marshal(facts)
	return string(b)
}

func checkCall(t *testing.T, h *handler, stage string, attrs map[string]any) checkCallResponse {
	t.Helper()
	resp := h.ExecuteWithCallbacks(context.Background(), plugin.Request{
		ID: "p", Action: "check_call",
		Args: map[string]string{"stage": stage, "facts": callFacts(attrs)},
	}, &stubHost{})
	if resp.Error != "" {
		t.Fatalf("check_call errored: %q", resp.Error)
	}
	var out checkCallResponse
	if err := json.Unmarshal([]byte(resp.StructuredContent), &out); err != nil {
		t.Fatalf("decode %q: %v", resp.StructuredContent, err)
	}
	return out
}

func TestCheckCall_Verdicts(t *testing.T) {
	h := policyHandler(t, policyRules)
	cases := []struct {
		name        string
		stage       string
		attrs       map[string]any
		wantVerdict string
		wantRule    string
		wantReason  string
	}{
		{"small payment", "pre", map[string]any{"tool.name": "bank.pay", "arg.amount": 50.0, "actor.group": "pro"},
			"allow", "", ""},
		{"large payment", "pre", map[string]any{"tool.name": "bank.pay", "arg.amount": 5000.0, "actor.group": "pro"},
			"block", "Large payments", "payment of 5000 is over 1000"},
		{"block beats requires", "pre", map[string]any{"tool.name": "bank.pay", "arg.amount": 5000.0, "actor.group": "trial"},
			"block", "Large payments", "payment of 5000 is over 1000"},
		{"trial payment", "pre", map[string]any{"tool.name": "bank.pay", "arg.amount": 50.0, "actor.group": "trial"},
			"requires", "Trial payments need approval", "approval from role finance"},
		{"delete", "pre", map[string]any{"tool.action": "delete", "actor.group": "pro"},
			"block", "No deletes", "deletes are not allowed"},
		{"admin delete, override across files", "pre", map[string]any{"tool.action": "delete", "actor.group": "admin"},
			"allow", "", ""},
		{"secret before the call", "pre", map[string]any{"tool.name": "kv.get", "result.secret": "x"},
			"allow", "", ""},
		{"secret in result", "post", map[string]any{"tool.name": "kv.get", "result.secret": "x"},
			"block", "No secrets in results", "the result carries a secret"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := checkCall(t, h, c.stage, c.attrs)
			if out.Verdict != c.wantVerdict || out.Rule != c.wantRule || out.Reason != c.wantReason {
				t.Fatalf("got %s / %q / %q, want %s / %q / %q (verdicts %+v)",
					out.Verdict, out.Rule, out.Reason, c.wantVerdict, c.wantRule, c.wantReason, out.Verdicts)
			}
		})
	}
}

func TestCheckCall_EmptyRulesDirAllows(t *testing.T) {
	out := checkCall(t, policyHandler(t, nil), "pre", map[string]any{"tool.name": "bank.pay"})
	if out.Verdict != "allow" || out.Verdicts == nil {
		t.Fatalf("want allow with an empty verdict list, got %+v", out)
	}
}

// Without rules_dir, or with a rule that does not compile, the check must
// fail rather than answer allow: the host decides with fail_open.
func TestCheckCall_Errors(t *testing.T) {
	run := func(h *handler) string {
		return h.ExecuteWithCallbacks(context.Background(), plugin.Request{
			ID: "p", Action: "check_call", Args: map[string]string{"facts": callFacts(nil)},
		}, &stubHost{}).Error
	}
	if err := run(&handler{}); !strings.Contains(err, "rules_dir") {
		t.Errorf("no rules_dir: error = %q", err)
	}
	if err := run(policyHandler(t, map[string]string{"bad": `rule "x" {`})); err == "" {
		t.Error("broken rule: want an error, got none")
	}
	if err := run(policyHandler(t, map[string]string{"env": `rule "x" { for records where attr "a" == env "SECRET" block "x" }`})); !strings.Contains(err, "`env` is not allowed") {
		t.Error("unsafe rule: want the source guard to refuse it")
	}
}

func TestCheckCall_HiddenFromModel(t *testing.T) {
	for _, a := range (&handler{}).Capabilities().Actions {
		if a.Name == "check_call" && !a.UserOnly {
			t.Fatal("check_call must be user_only so the model never sees it")
		}
	}
}

// A rules_dir that is configured but missing — a typo, an unmounted volume —
// must fail the check, never answer allow with no rules.
func TestCheckCall_MissingRulesDirFails(t *testing.T) {
	h := &handler{cfg: config{RulesDir: filepath.Join(t.TempDir(), "nope")}}
	resp := h.ExecuteWithCallbacks(context.Background(), plugin.Request{
		ID: "p", Action: "check_call", Args: map[string]string{"facts": callFacts(nil)},
	}, &stubHost{})
	if !strings.Contains(resp.Error, "rules_dir") {
		t.Fatalf("missing dir: want an error, got error=%q content=%q", resp.Error, resp.StructuredContent)
	}
}

// Two files that compile alone but name the same rule do not compile as the
// one program check_call runs.
func TestCheckCall_DuplicateRuleAcrossFilesFails(t *testing.T) {
	dup := `rule "Same" { for records where type == "tool_call" block "x" }`
	h := policyHandler(t, map[string]string{"a": dup, "b": dup})
	resp := h.ExecuteWithCallbacks(context.Background(), plugin.Request{
		ID: "p", Action: "check_call", Args: map[string]string{"facts": callFacts(nil)},
	}, &stubHost{})
	if !strings.Contains(resp.Error, "rules_dir as one program") {
		t.Fatalf("want a compile error for the directory, got %q", resp.Error)
	}
}

// The admin API refuses a rule that would break the directory as a whole.
func TestRuleStore_SaveRejectsDuplicateAcrossFiles(t *testing.T) {
	store := &ruleStore{RootDir: t.TempDir()}
	src := `rule "Same" { for records where type == "tool_call" block "x" }`
	if err := store.Save("a", src); err != nil {
		t.Fatalf("first save: %v", err)
	}
	err := store.Save("b", src)
	if _, ok := err.(*tln.CompileError); !ok {
		t.Fatalf("second save: want a *tln.CompileError (400), got %T %v", err, err)
	}
	// Replacing a rule with itself is not a duplicate.
	if err := store.Save("a", src); err != nil {
		t.Fatalf("re-save of the same rule: %v", err)
	}
}

// The compiled directory is reused until a file changes, then re-read.
func TestCheckCall_ReloadsChangedRules(t *testing.T) {
	h := policyHandler(t, map[string]string{"r": `rule "Pay" { for records where type == "tool_call" and attr "tool.name" == "bank.pay" block "x" }`})
	if got := checkCall(t, h, "pre", map[string]any{"tool.name": "bank.pay"}).Verdict; got != "block" {
		t.Fatalf("before change: verdict %s, want block", got)
	}
	path := filepath.Join(h.cfg.RulesDir, "r.tln")
	if err := os.WriteFile(path, []byte(`rule "Pay" { for records where type == "tool_call" and attr "tool.name" == "bank.refund" block "x" }`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Same size and same mtime second would hide the change on coarse clocks; bump the mtime.
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got := checkCall(t, h, "pre", map[string]any{"tool.name": "bank.pay"}).Verdict; got != "allow" {
		t.Fatalf("after change: verdict %s, want allow", got)
	}
}

// On a Kubernetes ConfigMap volume each rule file is a symlink into a
// ..data directory that is swapped on change; the swap must be seen.
func TestCheckCall_ReloadsConfigMapSwap(t *testing.T) {
	dir := t.TempDir()
	write := func(version, src string) {
		t.Helper()
		vdir := filepath.Join(dir, version)
		if err := os.Mkdir(vdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(vdir, "r.tln"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(version, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	// Same size on purpose: only the target changes.
	write("..v1", `rule "Pay" { for records where type == "tool_call" and attr "tool.name" == "bank.pay" block "x" }`)
	if err := os.Symlink(filepath.Join("..data", "r.tln"), filepath.Join(dir, "r.tln")); err != nil {
		t.Fatal(err)
	}
	h := &handler{cfg: config{RulesDir: dir}}
	if got := checkCall(t, h, "pre", map[string]any{"tool.name": "bank.pay"}).Verdict; got != "block" {
		t.Fatalf("v1: verdict %s, want block", got)
	}
	write("..v2", `rule "Pay" { for records where type == "tool_call" and attr "tool.name" == "bank.fee" block "x" }`)
	if got := checkCall(t, h, "pre", map[string]any{"tool.name": "bank.pay"}).Verdict; got != "allow" {
		t.Fatalf("v2: verdict %s, want allow", got)
	}
}
