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
	// strict makes a path the catalog does not know an error. Without it
	// (a catalog of another image version) it is a warning.
	strict bool
	// kindOf is nil without a catalog: node kinds then come from the
	// router alone.
	kindOf converge.KindOf
	// save writes the running configuration to its startup file after
	// every successful write.
	save bool
	// write bounds one write, the settling after a change under
	// service https included.
	write time.Duration
	// lock lets one write at a time. The client already sends one request
	// at a time; this holds a writer's turn from the first read to the
	// check after the commit, so that nobody writes into the window in
	// which a commit that restarts the API is still running.
	lock chan struct{}

	// What waiting for the restarted API takes; see settle.
	settleEvery  time.Duration
	settleSteady int
	// How many times a read is tried while the API restarts; see
	// readSteadily. A long wait is for after the provider's own write,
	// which settle makes.
	readRetries int
}

// newRouter makes a router of a client. The limits on waiting for the API
// are starting points, to be measured on a router: a change under
// service https restarts the API, and VyOS runs that commit in the
// background without saying when it is done, while a request arriving
// meanwhile is answered and silently not committed.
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

// maxAttempts is how often one write is planned and sent. A plan is built
// from what the router has, so a second attempt only does what is left.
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

// read returns what the router has under path.
func (r *router) read(ctx context.Context, path []string) (converge.Facts, error) {
	raw, err := r.api.Show(ctx, path)
	if errors.Is(err, vyosapi.ErrPathEmpty) {
		return converge.EmptyFacts(path), nil
	}
	if err != nil {
		return converge.Facts{}, err
	}
	return converge.ParseFacts(path, raw, r.kindOf)
}

// restarting reports whether an error of reading means that the API is
// restarting: something answered, with a status a running API never gives
// a reading, as measured on a router around a change under service https.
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

// readSteadily reads the router, giving the restart of its API a couple of
// tries over a couple of seconds: while it restarts, something answers a
// reading with a status the running API never gives. One that goes on
// answering such a thing is said as it is, at once: a long wait is for
// after the provider's own write, which settle makes, and an error that
// stays is for the user to see, not to wait minutes for. A router that
// answers nothing is not waited for either.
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

// NotConvergedError says that the router still differs from the
// declaration after every attempt.
type NotConvergedError struct {
	// Attempts is how many times the plan was sent.
	Attempts int
	// Plan is what still differs.
	Plan converge.Plan
	// Deferred says that the router answered the last commit as one it
	// would run in the background.
	Deferred bool
	// Secrets are the write-only secrets of which the router holds nothing
	// after every attempt.
	Secrets []vyossecret.Verdict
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
			e.Attempts, strings.Join(e.Plan.Explain(), "\n  "))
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

// The notice of a change that could not be read back; see keyTaken.
const (
	noticeKeyTakenSummary = "Configured, but not read back"
	noticeKeyTaken        = "The change took the router's node of the API key this provider signs with away (%s), " +
		"and the router refuses that key from now on, so nothing could be read back to confirm the commit. " +
		"VyOS answers a change under service https before its commit has run; a commit script that refuses it " +
		"says so in the router's log alone (show log). This run goes on without the router: configure the provider " +
		"with a key the router has now."
)

// run brings the router to what planOf asks for and returns the router as
// it is afterwards. The router is read before every attempt and the plan
// is made from that, so that an attempt that was interrupted, or lost in
// the restart of the API, is never repeated blindly: the next one only
// does what is left. When run returns without error the router has been
// read after its last commit and matched, or the notice says why it could
// not be read.
//
// wo are the commands of values the router is never compared with, the
// write-only secrets; nil sends none. They go with the first plan, and
// with a plan that repeats what did not go through. What the router holds
// of them is asked of what it shows after every commit that sent them,
// and is in wo.held: a secret the router holds another value of is an
// error, and one of which it holds nothing is sent again, as a lost
// commit leaves nothing to read back.
func (r *router) run(ctx context.Context, path []string, planOf func(converge.Facts) (converge.Plan, error), wo *secrets) (converge.Facts, string, error) {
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
			return facts, none, &NotConvergedError{Attempts: attempt - 1, Plan: plan, Deferred: deferred, Secrets: wo.lost()}
		}
		ops := plan.Operations()
		withSecrets := 0
		if wo != nil && (!wo.sent || !plan.Empty() || lost) {
			ops = append(ops, wo.ops...)
			wo.sent = true
			withSecrets = len(wo.ops)
		}
		taken, node := r.keyTaken(facts, ops)
		// The writes go through the session that the reads go through: it
		// has to see the active configuration, which the key being visible
		// in it tells. After a settle this is asked again, for the API has
		// just restarted.
		if err := r.keyVisible(ctx); err != nil {
			return facts, none, err
		}
		tflog.Info(ctx, "sending configuration to the router", sent(attempt, plan, withSecrets))

		data, err := r.api.Configure(ctx, ops)
		switch {
		case err != nil:
			if !retryable(err) {
				return facts, none, err
			}
			tflog.Warn(ctx, "the configure request did not go through; waiting, then reading the router before trying again",
				map[string]any{"error": err.Error()})
			// Reading right away would meet the same refusal while the API
			// is busy or restarting, and, when the request ran out of time,
			// would read a commit that may still be running. The same
			// waiting as after a change under service https, and, without
			// one, a pause that grows with the attempts.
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

// sent is what the log says of what is sent: the attempt, the commands of
// the plan, and how many write-only secrets go with them. Of the secrets'
// values nothing is written, not to a log: a log is written nowhere too.
func sent(attempt int, plan converge.Plan, secrets int) map[string]any {
	return map[string]any{"attempt": attempt, "commands": explain(plan.Operations()), "write-only secrets": secrets}
}

// secrets are the write-only values one write sends, and what the router
// came to hold of them.
type secrets struct {
	// ops are the commands. The values are in them, and nowhere else.
	ops []vyosapi.Operation
	// sent says the commands went with a commit.
	sent bool
	// held is what the router holds of every secret after the last commit
	// that sent them: one verdict per command, in the order of the
	// commands. A verdict's path is absolute.
	held []vyossecret.Verdict
}

// newSecrets makes the secrets of the commands to send; nil for none.
func newSecrets(ops []vyosapi.Operation) *secrets {
	if len(ops) == 0 {
		return nil
	}
	return &secrets{ops: ops}
}

// checked tells, now that their commit was made, what the router holds of
// every secret. A secret the router holds another value of than the one
// sent is an error: sending it again would come to the same. A secret of
// which the router holds nothing may be one whose commit was lost, and
// again says that there is one, to be sent with the next.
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

// SecretNotHeldError says that the router holds, under the path of a
// write-only secret, another value than the secret the provider sent.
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

// unreadable says what to make of a reading that fails right after a
// change: the error, unless the change took the router's node of the
// provider's own key away and the router now refuses that key. Nothing can
// be read back then, and the notice says so. node is that node.
func (r *router) unreadable(path []string, err error, taken bool, node string) (converge.Facts, string, error) {
	if taken && vyosapi.KeyRejected(err) {
		return converge.EmptyFacts(path), fmt.Sprintf(noticeKeyTaken, node), nil
	}
	return converge.Facts{}, "", err
}

// errStaleSession says that the API session does not see the active
// configuration. Measured on a stand (the K2b note in the stand checklist):
// after a restart of the API, its first session starts from a stale base,
// and a commit through it silently takes the rest of the configuration
// away. The read and the write go through the same session, so a reading
// that hides the key the request just authenticated with is the sign of
// it.
var errStaleSession = errors.New("the router does not show the API key the provider signs with among its API keys (service https api keys), although the request just passed authentication with it: " +
	"the session the API reads and writes through sees a configuration that is not the active one, and a commit through it would silently take the rest of the configuration away. " +
	"Nothing was written. Wait for the API to answer steadily and apply again; if it goes on, restart the API service on the router")

// keyVisible makes sure the router, read right now, still shows the key
// the provider signs with among its API keys. It is one reading, made
// before every write: the sign of a stale session, which a commit would
// make dangerous.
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

// keysOfAPI is where a VyOS router keeps a key of its API: under service
// https api keys id <name>, as the leaf key. A reading shows it as it is.
const keysOfAPI = "service https api keys id "

// keyTaken reports whether the commands take the router's node of the key
// this provider signs with away: the node itself, a node above it, or the
// key's value. From the commit on, the router refuses that key. The node
// is returned with it, or "" when the router does not have the key where
// an API key is kept.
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

func explain(ops []vyosapi.Operation) []string {
	out := make([]string, len(ops))
	for i, op := range ops {
		parts := append([]string{op.Op}, op.Path...)
		if op.Value != "" {
			parts = append(parts, op.Value)
		}
		out[i] = strings.Join(parts, " ")
	}
	return out
}

// touchesHTTPS reports whether any command changes service https, which
// restarts the API.
func touchesHTTPS(ops []vyosapi.Operation) bool {
	for _, op := range ops {
		if len(op.Path) >= 2 && op.Path[0] == "service" && op.Path[1] == "https" {
			return true
		}
	}
	return false
}

// retryable reports whether a failed configure request may be sent again
// once the router has been read: the router refused the commit because
// another one was running, or the web server in front of the API answered
// instead of it, as it does while the API restarts. Nothing is repeated
// as it was: run plans again from what the router has.
func retryable(err error) bool {
	var apiErr *vyosapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case 0:
		// The request got no answer in time. Whether it was committed is
		// exactly what reading the router will tell.
		return strings.Contains(apiErr.Message, "Client.Timeout") ||
			strings.Contains(apiErr.Message, "context deadline exceeded")
	}
	return strings.Contains(apiErr.Message, "temporarily locked")
}

// settle holds the writer's turn until the API answers reading steadily
// again after a change that restarted it.
//
// /info is no measure of that. Measured on a router: from the answer on,
// the old process of the API goes on answering /info for a while, and
// answers a reading with an internal error and a writing with a refusal;
// then the web server in front answers for it while the API restarts; only
// then is a reading answered again. A reading is what comes next, so a
// reading is what is waited for.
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
			// Refused for a reason that waiting does not change: the key
			// the change was made under is no longer the right one.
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

// notReady reports whether an error of reading means that the API is not
// ready again: it answered with an internal error, as its old process does
// while the commit is still running, the web server in front answered for
// it, or it did not answer at all. A not-found is among them, measured on a
// router: while the API restarts, a reading is answered with a 404 the
// running API never gives, for /retrieve is one of its routes.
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

// checked is what every resource does before it touches the router: the
// declaration must hold together, and the catalog, where there is one,
// must know its paths. Without a router, as while a plan is still being
// made, only the declaration itself is checked.
func checked(rt *router, spec converge.Spec, diags *diag.Diagnostics) {
	if err := converge.Check(spec); err != nil {
		diags.AddError("The declaration contradicts itself", err.Error())
		return
	}
	if rt != nil {
		diags.Append(rt.validate(spec)...)
	}
}

// settled is what comes after a write went through: the notice, when there
// is one, and otherwise the startup configuration, when the provider was
// asked to keep it in step.
func (r *router) settled(ctx context.Context, notice string, diags *diag.Diagnostics) {
	if notice != "" {
		tflog.Warn(ctx, notice)
		diags.AddWarning(noticeKeyTakenSummary, notice)
		return
	}
	r.saved(ctx, diags)
}

// saved keeps the startup configuration in step when the provider was
// asked to. A failure here leaves the router configured and is said as a
// warning: the configuration is right, only a reboot would undo it.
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
