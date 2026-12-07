package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentalon/opentalon/pkg/plugin"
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
