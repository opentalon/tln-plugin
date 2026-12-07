package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/opentalon/opentalon/pkg/plugin"
	"github.com/opentalon/tln-language/pkg/tln"
)

// callRecord is the record id the host writes a checked call's facts on
// (OpenTalon's internal/policyfacts.CallRecord); child records of the call's
// arrays are numbered after it.
const callRecord = "1"

// checkCallResponse is check_call's answer, the shape OpenTalon's policy
// check reads: the overall verdict, the rule and reason that decided it, and
// every verdict the rules gave so a host can log or explain all of them.
type checkCallResponse struct {
	Verdict  string       `json:"verdict"`
	Rule     string       `json:"rule,omitempty"`
	Reason   string       `json:"reason,omitempty"`
	Verdicts []verdictOut `json:"verdicts"`
}

// verdictOut is one rule verdict on the wire.
type verdictOut struct {
	Record   int    `json:"record"`
	Rule     string `json:"rule"`
	Kind     string `json:"kind"`
	Target   string `json:"target,omitempty"`
	Role     string `json:"role,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Priority string `json:"priority,omitempty"`
	Strict   bool   `json:"strict,omitempty"`
}

// execCheckCall runs the policy rules in rules_dir over one tool call's
// facts and folds their verdicts into one: any block blocks the call, else
// any requires asks for approval, else the call is allowed. allow verdicts
// never outvote a block — a rule that should win over another says so with
// `strict` / `overrides`, which tln resolves before the verdicts come back.
//
// The stage ("pre" or "post") is asserted as check.stage on the call's
// record so a rule can tell a call about to run from one that returned.
func (h *handler) execCheckCall(ctx context.Context, req plugin.Request, host plugin.HostCaller) plugin.Response {
	if h.cfg.RulesDir == "" {
		return plugin.Response{CallID: req.ID, Error: "check_call needs rules_dir: configure the directory of policy rules"}
	}
	var factsIn []evalFact
	if err := json.Unmarshal([]byte(req.Args["facts"]), &factsIn); err != nil {
		return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("facts must be a JSON array of {record_id,attribute,value}: %v", err)}
	}
	prog, n, err := h.policySource()
	if err != nil {
		return plugin.Response{CallID: req.ID, Error: "tln-plugin: " + err.Error()}
	}

	out := checkCallResponse{Verdict: tln.VerdictAllow, Verdicts: []verdictOut{}}
	if n > 0 {
		facts := make([]tln.Fact, 0, len(factsIn)+1)
		for _, f := range factsIn {
			facts = append(facts, tln.Fact{RecordID: f.RecordID, Attribute: f.Attribute, Value: f.Value})
		}
		if stage := req.Args["stage"]; stage != "" {
			facts = append(facts, tln.Fact{RecordID: callRecord, Attribute: ":attr/check.stage", Value: stage})
		}
		store := tln.NewMemoryStore()
		if err := store.Assert(ctx, facts); err != nil {
			return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("tln-plugin: assert facts: %v", err)}
		}
		res, err := prog.Run(ctx,
			tln.WithFactStore(store),
			tln.WithToolResolver(&tlnCaller{host: host}))
		if err != nil {
			return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("tln-plugin: run policy rules: %v", err)}
		}
		out = foldVerdicts(res.Verdicts)
	}

	slog.Info("tln-plugin: check_call", "call_id", req.ID, "stage", req.Args["stage"],
		"rules", n, "facts", len(factsIn), "verdict", out.Verdict, "rule", out.Rule)
	structured, err := json.Marshal(out)
	if err != nil {
		return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("tln-plugin: encode result: %v", err)}
	}
	return plugin.Response{
		CallID:            req.ID,
		Content:           "Policy verdict: " + out.Verdict + ".",
		StructuredContent: string(structured),
	}
}

// foldVerdicts picks the overall verdict: block over requires over allow,
// the first of the deciding kind (tln orders verdicts by rule name, then
// row) naming the rule and reason.
func foldVerdicts(verdicts []tln.Verdict) checkCallResponse {
	out := checkCallResponse{Verdict: tln.VerdictAllow, Verdicts: make([]verdictOut, 0, len(verdicts))}
	for _, v := range verdicts {
		out.Verdicts = append(out.Verdicts, verdictOut{
			Record: v.EntityID, Rule: v.Rule, Kind: v.Kind, Target: v.Target,
			Role: v.Role, Reason: v.Reason, Priority: v.Priority, Strict: v.Strict,
		})
	}
	for _, kind := range []string{tln.VerdictBlock, tln.VerdictRequires} {
		for _, v := range verdicts {
			if v.Kind != kind {
				continue
			}
			out.Verdict, out.Rule, out.Reason = v.Kind, v.Rule, v.Reason
			if out.Reason == "" && v.Role != "" {
				out.Reason = "approval from role " + v.Role
			}
			return out
		}
	}
	return out
}

// policyProgram is rules_dir compiled as one program, cached until the
// directory changes.
type policyProgram struct {
	mu   sync.Mutex
	key  string // the files the program was compiled from (rulesDirKey)
	prog *tln.Program
	n    int
	err  error
}

// policySource returns every rule in rules_dir compiled as one program, so a
// rule in one file can override a rule in another, and how many files it
// read.
//
// The program is guarded, read and compiled once per change of the
// directory; a check only runs it. A rules_dir that does not exist is an
// error, not an empty rule set: a typo or an unmounted volume must not turn
// every rule off. Each file passes the same source guard as a rule saved
// through the admin API, and the files must compile together — two files
// that each compile but name the same rule do not.
func (h *handler) policySource() (*tln.Program, int, error) {
	key, err := rulesDirKey(h.cfg.RulesDir)
	if err != nil {
		return nil, 0, err
	}
	p := &h.policy
	p.mu.Lock()
	defer p.mu.Unlock()
	if key != p.key {
		p.prog, p.n, p.err = h.readPolicy()
		p.key = key
		if p.err != nil {
			slog.Error("tln-plugin: policy rules in rules_dir do not compile; every check_call fails until they do",
				"rules_dir", h.cfg.RulesDir, "error", p.err)
		}
	}
	return p.prog, p.n, p.err
}

func (h *handler) readPolicy() (*tln.Program, int, error) {
	store := &ruleStore{RootDir: h.cfg.RulesDir, connectors: h.connectorNames}
	names, err := store.List()
	if err != nil {
		return nil, 0, err
	}
	var b strings.Builder
	for _, name := range names {
		src, err := store.Read(name)
		if err != nil {
			return nil, 0, fmt.Errorf("rule %q: %w", name, err)
		}
		if err := guardUnsafeSource(src, h.connectorNames); err != nil {
			return nil, 0, fmt.Errorf("rule %q: %w", name, err)
		}
		b.WriteString(src)
		b.WriteString("\n")
	}
	prog, err := tln.Compile(b.String(), tln.WithFilename("policy:"+h.cfg.RulesDir))
	if err != nil {
		return nil, 0, fmt.Errorf("rules_dir as one program: %w", err)
	}
	return prog, len(names), nil
}

// rulesDirKey identifies the directory's current content by its rule files'
// names and, following symlinks, their targets' paths, sizes and
// modification times. Following them matters: on a Kubernetes ConfigMap
// volume each file is a symlink into a ..data directory that is swapped on
// change, so the links themselves never change.
func rulesDirKey(dir string) (string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("rules_dir: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("rules_dir %q is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("rules_dir: %w", err)
	}
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tln") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("rules_dir: %w", err)
		}
		fi, err := os.Stat(target)
		if err != nil {
			return "", fmt.Errorf("rules_dir: %w", err)
		}
		fmt.Fprintf(&b, "%s\x00%s\x00%d\x00%d\n", e.Name(), target, fi.Size(), fi.ModTime().UnixNano())
	}
	return b.String(), nil
}
