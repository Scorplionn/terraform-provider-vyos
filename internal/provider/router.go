// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// router is one VyOS router as the provider has set it up.
type router struct {
	api  *vyosapi.Client
	tree *catalog.Tree
	// strict makes a path the catalog does not know an error; without it, a warning.
	strict bool
	// kindOf is nil without a catalog: node kinds then come from the router.
	kindOf converge.KindOf
	// save writes the running configuration to its startup file after every successful write.
	save bool
	// write bounds one write, the settling after a service https change included.
	write time.Duration
	// lock holds a writer's turn from the first read to the post-commit
	// check, so no one writes into the window of a commit that restarts
	// the API.
	lock chan struct{}

	// What waiting for the restarted API takes; see settle.
	settleEvery  time.Duration
	settleSteady int
	// How many reads are tried while the API restarts (see readSteadily); longer waits are settle's.
	readRetries int
}

// newRouter makes a router of a client. The wait limits are starting points:
// a service https change restarts the API in the background, and a request
// arriving during the restart is answered yet silently not committed.
func newRouter(api *vyosapi.Client, write time.Duration) *router {
	return &router{
		api:          api,
		write:        write,
		lock:         make(chan struct{}, 1),
		settleEvery:  500 * time.Millisecond,
		settleSteady: 3,
		readRetries:  2,
	}
}

// maxAttempts is how often one write is planned and sent; every attempt
// re-plans, so it only does what is left.
const maxAttempts = 3

// lockWrite takes the writer's turn, giving up when ctx is done.
func (r *router) lockWrite(ctx context.Context) (func(), error) {
	select {
	case r.lock <- struct{}{}:
		return func() { <-r.lock }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the router's other writes: %w", ctx.Err())
	}
}

// read returns what the router has under path. A change under service https
// is committed in the background, and until it is done the answer is a diff
// (converge.ErrUncommitted): that is waited out, as long as a write may take.
func (r *router) read(ctx context.Context, path []string) (converge.Facts, error) {
	for start := time.Now(); ; {
		facts, err := r.readOnce(ctx, path)
		if !errors.Is(err, converge.ErrUncommitted) {
			return facts, err
		}
		if time.Since(start) >= r.write {
			return facts, fmt.Errorf("after %s %w; if no commit is running, restart the API service on the router", r.write, err)
		}
		if serr := sleep(ctx, r.settleEvery); serr != nil {
			return facts, err
		}
	}
}

func (r *router) readOnce(ctx context.Context, path []string) (converge.Facts, error) {
	raw, err := r.api.Show(ctx, path)
	if errors.Is(err, vyosapi.ErrPathEmpty) {
		return converge.EmptyFacts(path), nil
	}
	if err != nil {
		return converge.Facts{}, err
	}
	return converge.ParseFacts(path, raw, r.kindOf)
}

// restarting reports whether a read error means the API is restarting: a status a running API never gives.
func restarting(err error) bool {
	var apiErr *vyosapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusInternalServerError, http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// readSteadily retries a read for a couple of seconds while the API
// restarts. A persistent restart status, or a router answering nothing,
// is returned at once; long waits are settle's, after the provider's own write.
func (r *router) readSteadily(ctx context.Context, path []string) (converge.Facts, error) {
	facts, err := r.read(ctx, path)
	for tries := 1; err != nil && restarting(err) && tries <= r.readRetries; tries++ {
		if err := sleep(ctx, r.settleEvery); err != nil {
			break
		}
		facts, err = r.read(ctx, path)
	}
	return facts, err
}

// NotConvergedError says the router still differs from the declaration after every attempt.
type NotConvergedError struct {
	// Attempts is how many times the plan was sent.
	Attempts int
	// Plan is what still differs.
	Plan converge.Plan
	// Deferred says the router answered that the last commit would run in the background.
	Deferred bool
	// Secrets are the write-only secrets the router holds nothing of after every attempt.
	Secrets []vyossecret.Verdict
	// hidden are the paths whose commands carry a secret; their values are
	// not in the text.
	hidden map[string]bool
}

func (e *NotConvergedError) Error() string {
	var s string
	if e.Plan.Empty() {
		s = fmt.Sprintf("the router holds nothing, after %d attempts, of the write-only secret sent to:", e.Attempts)
		for _, v := range e.Secrets {
			s += "\n  " + v.Path
		}
	} else {
		s = fmt.Sprintf("the router still differs after %d attempts:\n  %s",
			e.Attempts, strings.Join(shownPlan(e.Plan, e.hidden), "\n  "))
		for _, v := range e.Secrets {
			s += fmt.Sprintf("\n  the router holds nothing of the write-only secret sent to %s", v.Path)
		}
	}
	if e.Deferred {
		s += "\n\nThe router answered that the commit would run in the background, and does not say how it ended. " +
			"A commit script that refuses a change writes so to the router's log alone, and the router keeps its " +
			"configuration as it was. Measured on a VyOS router: the service https script refuses to be left " +
			"without an API key. The router's log (show log) says why."
	}
	return s
}

// shownPlan is what a still-differing plan may say to people: the values of
// secrets are not in it, and the names that are secrets themselves are
// numbered, alike wherever they are named.
func shownPlan(p converge.Plan, hidden map[string]bool) []string {
	type line struct {
		op     vyosapi.Operation
		reason string
	}
	lines := make([]line, 0, len(p.Deletes)+len(p.Sets))
	for _, c := range p.Deletes {
		lines = append(lines, line{c.Operation, c.Reason})
	}
	for _, c := range p.Sets {
		lines = append(lines, line{c.Operation, c.Reason})
	}
	paths := make([]string, len(lines))
	for i, l := range lines {
		paths[i] = catalog.JoinPath(l.op.Path)
	}
	masked := vyossecret.HideNames("", paths)
	out := make([]string, 0, len(lines)+len(p.Notes))
	for i, l := range lines {
		text := strings.Join(append([]string{l.op.Op}, strings.Fields(masked[i])...), " ")
		if l.op.Value != "" {
			if hidden[paths[i]] || vyossecret.IsSecret(paths[i]) {
				text += " (sensitive value)"
			} else {
				text += " " + l.op.Value
			}
		}
		out = append(out, fmt.Sprintf("%s (%s)", text, l.reason))
	}
	return append(out, p.Notes...)
}

// The notice of a change that could not be read back; see keyTaken.
const (
	noticeKeyTakenSummary = "Configured, but not read back"
	noticeKeyTaken        = "The change took the router's node of the API key this provider signs with away (%s), " +
		"and the router refuses that key from now on, so nothing could be read back to confirm the commit. " +
		"VyOS answers a change under service https before its commit has run; a commit script that refuses it " +
		"says so in the router's log alone (show log). This run goes on without the router: configure the provider " +
		"with a key the router has now."
)

// run brings the router to what planOf asks for, re-reading and re-planning
// before every attempt so a lost or interrupted commit is never repeated
// blindly. wo are write-only secret commands, sent with the first plan;
// nil sends none. hidden are the absolute paths whose commands carry a
// secret declared in secrets or secrets_wo: their values, and the names of
// the nodes that are secrets themselves, are not shown in the log or in the
// error. After their commit wo.held says what the router holds: another
// value is an error, nothing means a lost commit and a resend.
func (r *router) run(ctx context.Context, path []string, planOf func(converge.Facts) (converge.Plan, error), wo *secrets, hidden map[string]bool) (converge.Facts, string, error) {
	const none = ""
	facts, err := r.readSteadily(ctx, path)
	if err != nil {
		return facts, none, err
	}
	deferred := false
	for attempt := 1; ; attempt++ {
		plan, err := planOf(facts)
		if err != nil {
			return facts, none, err
		}
		var lost bool
		switch {
		case wo == nil:
			if plan.Empty() {
				return facts, none, nil
			}
		case wo.sent:
			if lost, err = wo.checked(facts); err != nil {
				return facts, none, err
			}
			if plan.Empty() && !lost {
				return facts, none, nil
			}
		}
		if attempt == maxAttempts {
			return facts, none, &NotConvergedError{Attempts: attempt - 1, Plan: plan, Deferred: deferred, Secrets: wo.lost(), hidden: hidden}
		}
		ops := plan.Operations()
		withSecrets := 0
		if wo != nil && (!wo.sent || !plan.Empty() || lost) {
			ops = append(ops, wo.ops...)
			wo.sent = true
			withSecrets = len(wo.ops)
		}
		taken, node := r.keyTaken(facts, ops)
		// Reads and writes share one session; the key being visible in it
		// is the sign of the active configuration. Rechecked after a settle.
		if err := r.keyVisible(ctx); err != nil {
			return facts, none, err
		}
		tflog.Info(ctx, "sending configuration to the router", sent(attempt, plan, withSecrets, hidden))

		data, err := r.api.Configure(ctx, ops)
		switch {
		case err != nil:
			// Whether the request may be sent again is decided by the
			// router's own words, before the secrets are taken out of them.
			if !retryable(err) {
				return facts, none, shownConfigureError(err, ops, hidden)
			}
			tflog.Warn(ctx, "the configure request did not go through; waiting, then reading the router before trying again",
				map[string]any{"error": shownConfigureError(err, ops, hidden).Error()})
			// Reading now would hit the same refusal or a commit still
			// running: the settle wait after a service https change,
			// otherwise a pause that grows with the attempts.
			if touchesHTTPS(ops) {
				if err := r.settle(ctx, path); err != nil {
					return r.unreadable(path, err, taken, node)
				}
			} else if err := sleep(ctx, r.settleEvery*time.Duration(attempt)); err != nil {
				return facts, none, fmt.Errorf("waiting to try again: %w", err)
			}
		case touchesHTTPS(ops) || vyosapi.CommitDeferred(data):
			deferred = vyosapi.CommitDeferred(data)
			if err := r.settle(ctx, path); err != nil {
				return r.unreadable(path, err, taken, node)
			}
		}
		if facts, err = r.read(ctx, path); err != nil {
			return r.unreadable(path, err, taken, node)
		}
	}
}

// sent is the log entry for a write; secret values never appear in it, and
// neither do the names of the nodes that are secrets themselves.
func sent(attempt int, plan converge.Plan, secrets int, hidden map[string]bool) map[string]any {
	return map[string]any{"attempt": attempt, "commands": explain(plan.Operations(), hidden), "write-only secrets": secrets}
}

// secrets are the write-only values one write sends and what the router holds of them.
type secrets struct {
	// ops are the commands; the values are in them and nowhere else.
	ops []vyosapi.Operation
	// sent says the commands went with a commit.
	sent bool
	// held is one verdict per command after the last commit that sent them; a path is absolute.
	held []vyossecret.Verdict
}

// newSecrets makes the secrets of the commands to send; nil for none.
func newSecrets(ops []vyosapi.Operation) *secrets {
	if len(ops) == 0 {
		return nil
	}
	return &secrets{ops: ops}
}

// checked says what the router holds of each secret after their commit.
// Another value is an error, resending would not change it; nothing held
// may be a lost commit, reported as again for a resend.
func (s *secrets) checked(facts converge.Facts) (again bool, err error) {
	var wrong []vyossecret.Verdict
	s.held = s.held[:0]
	for _, op := range s.ops {
		v := vyossecret.Hold(catalog.JoinPath(op.Path), op.Value, facts.Leaf)
		s.held = append(s.held, v)
		switch v.State {
		case vyossecret.Differs:
			wrong = append(wrong, v)
		case vyossecret.Gone:
			again = true
		}
	}
	if len(wrong) > 0 {
		return false, &SecretNotHeldError{Verdicts: wrong}
	}
	return again, nil
}

// lost are the secrets of which the router holds nothing; nil without secrets.
func (s *secrets) lost() []vyossecret.Verdict {
	if s == nil {
		return nil
	}
	var lost []vyossecret.Verdict
	for _, v := range s.held {
		if v.State == vyossecret.Gone {
			lost = append(lost, v)
		}
	}
	return lost
}

// SecretNotHeldError says the router holds another value under a sent write-only secret's path.
type SecretNotHeldError struct{ Verdicts []vyossecret.Verdict }

func (e *SecretNotHeldError) Error() string {
	paths := make([]string, len(e.Verdicts))
	for i, v := range e.Verdicts {
		paths[i] = v.Path
	}
	sort.Strings(paths)
	return "the router holds another value under the write-only secret sent to:\n  " + strings.Join(paths, "\n  ") +
		"\n\nWhat is there is not made of the value the provider sent: the secret was changed on the router as it " +
		"was being set, or the router makes something else of it than it makes of such a value. Applying again " +
		"sends the secret again."
}

// unreadable sorts out a failed read after a change. If the change removed
// the provider's own key node and the key is refused, nothing can be read
// back and the notice says so; otherwise the error stands.
func (r *router) unreadable(path []string, err error, taken bool, node string) (converge.Facts, string, error) {
	if taken && vyosapi.KeyRejected(err) {
		return converge.EmptyFacts(path), fmt.Sprintf(noticeKeyTaken, node), nil
	}
	return converge.Facts{}, "", err
}

// errStaleSession says the API session does not see the active configuration:
// after an API restart its first session starts stale, and a commit through
// it silently wipes the rest (measured on a stand, K2b). Reads and writes
// share the session, so a reading hiding the just-used key is the sign.
var errStaleSession = errors.New("the router does not show the API key the provider signs with among its API keys (service https api keys), although the request just passed authentication with it: " +
	"the session the API reads and writes through sees a configuration that is not the active one, and a commit through it would silently take the rest of the configuration away. " +
	"Nothing was written. Wait for the API to answer steadily and apply again; if it goes on, restart the API service on the router")

// keyVisible reads service https api keys before every write to confirm the
// provider's key is still shown there: the stale-session sign.
func (r *router) keyVisible(ctx context.Context) error {
	facts, err := r.readSteadily(ctx, []string{"service", "https", "api", "keys"})
	if err != nil {
		return err
	}
	found := ""
	facts.EachLeaf(func(path, value string) {
		if value == r.api.Key() && strings.HasPrefix(path, keysOfAPI) {
			found = path
		}
	})
	if found == "" {
		return errStaleSession
	}
	return nil
}

// keysOfAPI prefixes an API key's path: service https api keys id <name>.
const keysOfAPI = "service https api keys id "

// keyTaken reports whether the commands remove the provider's own key node
// or replace its value; the router refuses that key from the commit on.
// The node is returned, or "" if the router has no such key.
func (r *router) keyTaken(facts converge.Facts, ops []vyosapi.Operation) (taken bool, node string) {
	facts.EachLeaf(func(path, value string) {
		if value == r.api.Key() && strings.HasPrefix(path, keysOfAPI) && strings.HasSuffix(path, " key") {
			node = path
		}
	})
	if node == "" {
		return false, ""
	}
	for _, op := range ops {
		p := catalog.JoinPath(op.Path)
		switch {
		case op.Op == "delete" && (p == node || strings.HasPrefix(node, p+" ")):
			return true, node
		case op.Op == "set" && p == node && op.Value != "" && op.Value != r.api.Key():
			return true, node
		}
	}
	return false, node
}

// explain names the commands: a value the path is declared a secret by, or
// whose node holds one wherever it is, is shown as (sensitive value), and a
// name that is a secret itself is numbered.
func explain(ops []vyosapi.Operation, hidden map[string]bool) []string {
	paths := make([]string, len(ops))
	for i, op := range ops {
		paths[i] = catalog.JoinPath(op.Path)
	}
	// One call for the whole list: a community has the same number wherever
	// it is named.
	masked := vyossecret.HideNames("", paths)
	out := make([]string, len(ops))
	for i, op := range ops {
		parts := append([]string{op.Op}, strings.Fields(masked[i])...)
		if op.Value != "" {
			if hidden[paths[i]] || vyossecret.IsSecret(paths[i]) {
				parts = append(parts, "(sensitive value)")
			} else {
				parts = append(parts, op.Value)
			}
		}
		out[i] = strings.Join(parts, " ")
	}
	return out
}

// shownConfigureError takes the secrets out of the router's own words: the
// values of the secrets among the operations, longest first, and the names
// of the nodes that are secrets themselves, numbered. The ordinary values
// the router quotes stay, for they tell why it refused.
func shownConfigureError(err error, ops []vyosapi.Operation, hidden map[string]bool) error {
	var apiErr *vyosapi.Error
	if !errors.As(err, &apiErr) {
		return err
	}
	paths := make([]string, len(ops))
	for i, op := range ops {
		paths[i] = catalog.JoinPath(op.Path)
	}
	var values []string
	for i, op := range ops {
		if op.Value != "" && (hidden[paths[i]] || vyossecret.IsSecret(paths[i])) {
			values = append(values, op.Value)
		}
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, v := range values {
		apiErr.Message = strings.ReplaceAll(apiErr.Message, v, "(sensitive value)")
	}
	masked := vyossecret.HideNames("", paths)
	var names [][2]string
	for i, p := range paths {
		if masked[i] == p {
			continue
		}
		said, shown := strings.Fields(p), strings.Fields(masked[i])
		// What stands for the name is several words, "(sensitive value 1)".
		words := len(shown) - len(said) + 1
		for j := range said {
			if said[j] != shown[j] {
				names = append(names, [2]string{said[j], strings.Join(shown[j:j+words], " ")})
				break
			}
		}
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i][0]) > len(names[j][0]) })
	for _, pair := range names {
		apiErr.Message = strings.ReplaceAll(apiErr.Message, pair[0], pair[1])
	}
	return err
}

// touchesHTTPS reports whether any command changes service https, which restarts the API.
func touchesHTTPS(ops []vyosapi.Operation) bool {
	for _, op := range ops {
		if len(op.Path) >= 2 && op.Path[0] == "service" && op.Path[1] == "https" {
			return true
		}
	}
	return false
}

// retryable reports whether a failed configure request may be retried after
// a re-read: commit lock contention, or the front web server answering while
// the API restarts. Nothing is replayed as is; run re-plans.
func retryable(err error) bool {
	var apiErr *vyosapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case 0:
		// No answer in time; a re-read tells whether it was committed.
		return strings.Contains(apiErr.Message, "Client.Timeout") ||
			strings.Contains(apiErr.Message, "context deadline exceeded")
	}
	return strings.Contains(apiErr.Message, "temporarily locked")
}

// settle holds the writer's turn until reads answer steadily again after a
// service https change. /info is no measure: the old API process keeps
// answering it during the restart, while a reading is what comes back last.
func (r *router) settle(ctx context.Context, path []string) error {
	ctx, cancel := context.WithTimeout(ctx, r.write)
	defer cancel()

	steady := 0
	var last error
	for {
		if _, err := r.read(ctx, path); err == nil {
			if steady++; steady >= r.settleSteady {
				return nil
			}
		} else if !notReady(err) {
			// Refused for a reason waiting does not change, as a wrong key.
			return err
		} else {
			steady, last = 0, err
		}
		if err := sleep(ctx, r.settleEvery); err != nil {
			if last == nil {
				last = err
			}
			return fmt.Errorf("the API did not answer reading steadily within %s after a change under service https: %w", r.write, last)
		}
	}
}

// notReady reports whether a read error means the API is not back yet: an
// internal error from its old process, the front web server answering, or
// silence. A 404 counts, measured on a router: a running API never gives one.
func notReady(err error) bool {
	var apiErr *vyosapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case 0, http.StatusInternalServerError, http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting: %w", ctx.Err())
	}
}

// validate checks a declaration against the catalog, if there is one.
func (r *router) validate(spec converge.Spec) diag.Diagnostics {
	var diags diag.Diagnostics
	if r.tree == nil {
		return diags
	}
	for _, issue := range converge.Validate(spec, r.tree) {
		if r.strict {
			diags.AddError("Path not allowed by the VyOS node catalog", issue.String())
			continue
		}
		diags.AddWarning("Path the node catalog of another VyOS version does not know as this", issue.String())
	}
	return diags
}

// checked validates the declaration itself and, with a router, its paths
// against the catalog. Without a router, as during planning, only the
// declaration is checked.
func checked(rt *router, spec converge.Spec, diags *diag.Diagnostics) {
	if err := converge.Check(spec); err != nil {
		diags.AddError("The declaration contradicts itself", err.Error())
		return
	}
	if rt != nil {
		diags.Append(rt.validate(spec)...)
	}
}

// checkedContents is checked for a resource whose path is not known yet: the
// spec has no path then, and would read as the whole configuration. Only what
// holds wherever the resource is gets checked; the rest waits for the path.
func checkedContents(spec converge.Spec, diags *diag.Diagnostics) {
	if err := converge.CheckContents(spec); err != nil {
		diags.AddError("The declaration contradicts itself", err.Error())
	}
}

// settled reports the notice, if any, or saves the startup configuration when asked.
func (r *router) settled(ctx context.Context, notice string, diags *diag.Diagnostics) {
	if notice != "" {
		tflog.Warn(ctx, notice)
		diags.AddWarning(noticeKeyTakenSummary, notice)
		return
	}
	r.saved(ctx, diags)
}

// saved saves the startup configuration when asked. A failure is a warning:
// the router is configured, only a reboot would undo it.
func (r *router) saved(ctx context.Context, diags *diag.Diagnostics) {
	if !r.save {
		return
	}
	tflog.Info(ctx, "saving the startup configuration")
	if err := r.api.Save(ctx); err != nil {
		diags.AddWarning("Configured, but not saved",
			"The router runs the new configuration, but writing it to the startup configuration failed: "+err.Error()+
				"\nRebooting the router would undo the change. Save it on the router, or apply again.")
	}
}
