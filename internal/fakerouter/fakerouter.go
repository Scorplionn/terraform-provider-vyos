// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package fakerouter is a fake VyOS HTTPS API for the provider's tests.
// It simulates API restarts and deferred service https commits.
// Nothing of it is shipped in the provider.
package fakerouter

import (
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Scorplionn/terraform-provider-vyos/internal/catalog"
	"github.com/Scorplionn/terraform-provider-vyos/internal/converge"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyosapi"
	"github.com/Scorplionn/terraform-provider-vyos/internal/vyossecret"
)

// Options configures a Router.
type Options struct {
	// Config is the initial configuration, as showConfig returns it.
	Config json.RawMessage
	// Version is what /info reports. Default "1.5.1".
	Version string
	// Key authenticates the API. Default "key".
	Key string
	// Tree gives node kinds from the catalog; without it a value set on an
	// unknown node makes a leaf.
	Tree *catalog.Tree
	// SeedAuthKey puts the auth key under service https api keys id provider,
	// only when the configuration names no API keys of its own. The provider
	// refuses to write until a reading shows this key.
	SeedAuthKey bool
	// Rewrites are what the commit does to some values; see Rewrite.
	Rewrites []RewriteOf
}

// RewriteOf moves the value at From to Into at every commit and removes From.
// Paths are absolute, as the CLI writes them.
type RewriteOf struct{ From, Into string }

// Router is the fake VyOS API.
type Router struct {
	opts Options
	kind converge.KindOf

	mu       sync.Mutex
	conf     map[string]any
	commands []string // every configure command, as the CLI writes it
	saves    int
	rewrites []rewrite

	// dropN, failN and failVer sabotage the next configure requests;
	// see DropNext and FailNext.
	dropN, failN, failVer int
	// httpsBusy and httpsDown apply to changes under service https;
	// see HTTPSRestart.
	httpsBusy, httpsDown time.Duration
	// While busyUntil is ahead, the API answers /info only; while downUntil
	// is, it answers nothing. downUntil starts when busyUntil expires.
	busyUntil, downUntil time.Time
	failSave             bool
	// keyAt is the leaf holding the API key, where VyOS keeps it; see
	// KeyIsAt. nil while the key is only an option.
	keyAt []string
	// keyGone is set once a commit removed the key leaf: the key is refused then on.
	keyGone bool
	// keepKey refuses, in the background, a commit removing the last key;
	// see KeepLastKey.
	keepKey bool
}

// New makes a Router.
func New(opt Options) (*Router, error) {
	r := &Router{opts: opt, conf: map[string]any{}}
	if len(opt.Config) > 0 {
		if err := json.Unmarshal(opt.Config, &r.conf); err != nil {
			return nil, fmt.Errorf("fake router: configuration: %w", err)
		}
	}
	if opt.Tree != nil {
		r.kind = converge.TreeKindOf(opt.Tree)
	}
	if opt.Version == "" {
		r.opts.Version = "1.5.1"
	}
	if opt.Key == "" {
		r.opts.Key = "key"
	}
	for _, rw := range opt.Rewrites {
		if err := r.Rewrite(rw.From, rw.Into); err != nil {
			return nil, err
		}
	}
	if opt.SeedAuthKey {
		r.seedAuthKey()
	}
	return r, nil
}

// seedAuthKey puts the auth key under service https api keys id provider,
// as a router keeps its API key. Skipped when the configuration already
// names API keys of its own.
func (r *Router) seedAuthKey() {
	service, _ := r.conf["service"].(map[string]any)
	if service == nil {
		service = map[string]any{}
		r.conf["service"] = service
	}
	https, _ := service["https"].(map[string]any)
	if https == nil {
		https = map[string]any{}
		service["https"] = https
	}
	api, _ := https["api"].(map[string]any)
	if api == nil {
		api = map[string]any{}
		https["api"] = api
	}
	keys, _ := api["keys"].(map[string]any)
	if keys == nil {
		// No API keys in the configuration: the seed goes in. An existing
		// keys node, even empty, belongs to the tests and is left alone.
		keys = map[string]any{}
		api["keys"] = keys
		id, _ := keys["id"].(map[string]any)
		if id == nil {
			id = map[string]any{}
			keys["id"] = id
		}
		id["provider"] = map[string]any{"key": r.opts.Key}
	}
}

// Handler serves the API.
func (r *Router) Handler() http.Handler { return http.HandlerFunc(r.serve) }

// DropNext answers the next n configure requests as committed while applying
// nothing: a commit lost in an API restart.
func (r *Router) DropNext(n int) { r.mu.Lock(); r.dropN = n; r.mu.Unlock() }

// FailNext answers the next n configure requests with status, as the front
// web server does while the API restarts.
func (r *Router) FailNext(n, status int) { r.mu.Lock(); r.failN, r.failVer = n, status; r.mu.Unlock() }

// HTTPSRestart makes changes under service https go through a VyOS restart,
// as measured on a router: busy, the old process answers /info but fails reads
// and refuses writes; down, the front web server answers instead.
func (r *Router) HTTPSRestart(busy, down time.Duration) {
	r.mu.Lock()
	r.httpsBusy, r.httpsDown = busy, down
	r.mu.Unlock()
}

// BusyFor makes the API busy for d from now; see HTTPSRestart.
func (r *Router) BusyFor(d time.Duration) {
	r.mu.Lock()
	r.busyUntil = time.Now().Add(d)
	r.mu.Unlock()
}

func (r *Router) busy() bool { return r.busyUntil.After(time.Now()) }

func (r *Router) down() bool {
	now := time.Now()
	return !r.busyUntil.After(now) && r.downUntil.After(now)
}

// DownFor makes the API answer nothing for d from now.
func (r *Router) DownFor(d time.Duration) {
	r.mu.Lock()
	r.downUntil = time.Now().Add(d)
	r.mu.Unlock()
}

// FailSave makes saving the configuration fail.
func (r *Router) FailSave() { r.mu.Lock(); r.failSave = true; r.mu.Unlock() }

// KeyIsAt names the leaf whose value is the API key, where a VyOS router keeps
// it (service https api keys id <name> key). From the commit removing that leaf
// on, the API refuses the key. The path is absolute.
func (r *Router) KeyIsAt(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	parts, err := catalog.SplitPath(path)
	if err != nil {
		return fmt.Errorf("fake router: the key at %q: %w", path, err)
	}
	r.keyAt = parts
	return nil
}

// KeepLastKey refuses, in the background, a commit removing the last API key,
// as measured on VyOS: the request answers as committed, the service https
// commit script refuses, and the configuration stays as it was.
func (r *Router) KeepLastKey() { r.mu.Lock(); r.keepKey = true; r.mu.Unlock() }

// hasKey reports whether the configuration still holds the API key.
func (r *Router) hasKey() bool {
	if r.keyAt == nil {
		return true
	}
	value, ok := r.lookup(r.keyAt)
	text, isValue := value.(string)
	return ok && isValue && text == r.opts.Key
}

// rewrite moves the value of from to into at every commit and removes from.
// Into a hash leaf (encrypted-password) the value is stored as a hash.
type rewrite struct {
	from, into []string
	hashed     bool
}

// Rewrite moves the value at from to into at every commit and removes from,
// as a commit turns plaintext-password into encrypted-password. Into a hash
// leaf it stores a VyOS hash: a login password hash or an SNMPv3 key, fresh
// salt per commit, fewest rounds the provider checks.
func (r *Router) Rewrite(from, into string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := catalog.SplitPath(from)
	if err != nil {
		return fmt.Errorf("fake router: rewriting %q: %w", from, err)
	}
	i, err := catalog.SplitPath(into)
	if err != nil {
		return fmt.Errorf("fake router: rewriting into %q: %w", into, err)
	}
	r.rewrites = append(r.rewrites, rewrite{from: f, into: i, hashed: i[len(i)-1] == hashedLeaf})
	return nil
}

// hashedLeaf is the leaf the router keeps the hash of a password in.
const hashedLeaf = "encrypted-password"

// hashRounds is the fewest rounds the provider handles in a router hash.
const hashRounds = 1000

// An SNMPv3 user's key is made with the engine ID the configuration names.
const (
	snmpUsers   = "service snmp v3 user "
	snmpEngine  = "service snmp v3 engineid"
	snmpAuthSHA = "sha"
)

// madeOf makes what the router keeps of a password: an SNMPv3 key from the
// engine ID (SHA-1 mixed in for auth type sha), or a crypt hash otherwise.
func (r *Router) madeOf(from []string, password string) string {
	if user, _, under := strings.Cut(strings.TrimPrefix(catalog.JoinPath(from), snmpUsers), " "); under && user != "" {
		engineid, _ := r.lookup(strings.Fields(snmpEngine))
		engine, isEngine := engineid.(string)
		authType, _ := r.lookup(strings.Fields(snmpUsers + user + " auth type"))
		if key, ok := vyossecret.SNMPv3Key(password, engine, authType == snmpAuthSHA); isEngine && ok {
			return key
		}
	}
	// Every character crypto/rand.Text produces is valid in a crypt salt.
	return vyossecret.SHA512Crypt(password, crand.Text()[:12], hashRounds)
}

// Change applies commands as if made on the router's CLI: drift a resource
// has to notice.
func (r *Router) Change(ops []vyosapi.Operation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.apply(ops)
}

// Config returns the configuration as it is now.
func (r *Router) Config() json.RawMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	out, _ := json.Marshal(r.conf)
	return out
}

// Commands returns every command of every configure request so far.
func (r *Router) Commands() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.commands...)
}

// Saves returns how many times the configuration was saved.
func (r *Router) Saves() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saves
}

func (r *Router) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.down() {
		badGateway(w)
		return
	}
	switch req.URL.Path {
	case "/info":
		// The API answers /info while it is busy as ever.
		_, _ = fmt.Fprintf(w, `{"success":true,"data":{"version":%q,"hostname":"fake"}}`, r.opts.Version)
	case "/retrieve":
		r.retrieve(w, req)
	case "/configure":
		r.configure(w, req)
	case "/config-file":
		if _, _, ok := form(req); !ok {
			http.Error(w, "not a form", http.StatusBadRequest)
			return
		}
		if r.failSave {
			http.Error(w, "read-only file system", http.StatusInternalServerError)
			return
		}
		r.saves++
		_, _ = io.WriteString(w, `{"success":true,"data":""}`)
	default:
		http.NotFound(w, req)
	}
}

func (r *Router) retrieve(w http.ResponseWriter, req *http.Request) {
	key, data, ok := form(req)
	if !ok {
		http.Error(w, "not a form", http.StatusBadRequest)
		return
	}
	if r.refuses(key) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"error":"Valid API key is required"}`)
		return
	}
	if r.busy() {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"success":false,"error":"An internal error occurred. Check the logs for details.","data":null}`)
		return
	}
	var op struct {
		Op   string   `json:"op"`
		Path []string `json:"path"`
	}
	if err := json.Unmarshal(data, &op); err != nil || op.Op != "showConfig" {
		http.Error(w, "only showConfig", http.StatusNotImplemented)
		return
	}
	node, found := r.lookup(op.Path)
	if !found {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"error":"Configuration under specified path is empty"}`)
		return
	}
	// As VyOS does: a tag node is answered under its own name.
	if r.kind != nil && len(op.Path) > 0 {
		if kind, ok := r.kind(op.Path); ok && kind == catalog.KindTag {
			node = map[string]any{op.Path[len(op.Path)-1]: node}
		}
	}
	out, _ := json.Marshal(node)
	_, _ = fmt.Fprintf(w, `{"success":true,"data":%s}`, out)
}

func (r *Router) configure(w http.ResponseWriter, req *http.Request) {
	key, data, ok := form(req)
	if !ok {
		http.Error(w, "not a form", http.StatusBadRequest)
		return
	}
	if r.refuses(key) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"error":"Valid API key is required"}`)
		return
	}
	if r.busy() {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"error":"Configuration system temporarily locked due to another commit in progress","data":null}`)
		return
	}
	if r.failN > 0 {
		r.failN--
		http.Error(w, "restarting", r.failVer)
		return
	}
	var ops []vyosapi.Operation
	if err := json.Unmarshal(data, &ops); err != nil {
		http.Error(w, "broken request", http.StatusBadRequest)
		return
	}
	for _, op := range ops {
		line := op.Op + " " + strings.Join(op.Path, " ")
		if op.Value != "" {
			line += " " + op.Value
		}
		r.commands = append(r.commands, line)
	}
	if r.dropN > 0 {
		r.dropN--
		_, _ = io.WriteString(w, `{"success":true,"data":""}`)
		return
	}
	before := r.snapshot()
	if err := r.apply(ops); err != nil {
		// apply rolled back: a refused commit leaves no trace.
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success":false,"error":%q}`, err.Error())
		return
	}
	// The service https commit script refuses a router left without an API
	// key: the changes are undone and the caller is not told. The answer and
	// the busy window match any change under service https.
	refused := r.keyGone && r.keepKey
	if refused {
		r.conf, r.keyGone = before, false
	}
	if refused || touchesHTTPS(ops) && (r.httpsBusy > 0 || r.httpsDown > 0) {
		r.busyUntil = time.Now().Add(r.httpsBusy)
		r.downUntil = r.busyUntil.Add(r.httpsDown)
		_, _ = io.WriteString(w, `{"success":true,"data":"commit will be called in the background"}`)
		return
	}
	_, _ = io.WriteString(w, `{"success":true,"data":""}`)
}

// refuses reports whether requests signed with key are rejected: wrong key,
// or a commit removed it.
func (r *Router) refuses(key string) bool { return key != r.opts.Key || r.keyGone }

// badGateway writes the front web server's answer while the API restarts.
func badGateway(w http.ResponseWriter) {
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n"+
		"<body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>\r\n")
}

// apply applies all commands or none: a refused one reverts everything.
func (r *Router) apply(ops []vyosapi.Operation) error {
	saved := r.snapshot()
	hadKey := r.hasKey()
	for _, op := range ops {
		if len(op.Path) == 0 {
			r.conf = saved
			return errors.New("path is empty")
		}
		var err error
		switch op.Op {
		case "set":
			err = r.set(op.Path, op.Value)
		case "delete":
			r.remove(op.Path)
		default:
			err = fmt.Errorf("unknown operation %q", op.Op)
		}
		if err != nil {
			r.conf = saved
			return err
		}
	}
	// Commit-time rewrites, after the commands.
	for _, rw := range r.rewrites {
		value, ok := r.lookup(rw.from)
		if !ok {
			continue
		}
		text, isValue := value.(string)
		if !isValue {
			continue
		}
		if rw.hashed {
			text = r.madeOf(rw.from, text)
		}
		if err := r.set(rw.into, text); err != nil {
			r.conf = saved
			return err
		}
		r.remove(rw.from)
	}
	// Removing the API key revokes the API's trust.
	if hadKey && !r.hasKey() {
		r.keyGone = true
	}
	return nil
}

// refusedValue rejects values containing quotes, with the router's own words.
func refusedValue(value string) error {
	switch {
	case strings.Contains(value, `"`):
		//nolint:staticcheck // The router's words, capital and all.
		return errors.New("Cannot use the double quote (\") character in a value string\nValue validation failed\nSet failed")
	case strings.Contains(value, "'"):
		//nolint:staticcheck // The router's words, capital and all.
		return errors.New("Cannot use the single quote (') character in a value string\nValue validation failed\nSet failed")
	}
	return nil
}

// set applies one set command: a leaf takes the value, a multi node appends
// it, a tag node uses it as a child node name.
func (r *Router) set(path []string, value string) error {
	if err := refusedValue(value); err != nil {
		return err
	}
	name := path[len(path)-1]
	parent, err := r.make(path[:len(path)-1])
	if err != nil {
		return err
	}
	shown := strings.Join(path, " ")
	switch old := parent[name].(type) {
	case map[string]any:
		if value == "" {
			return nil // the node is there already
		}
		return fmt.Errorf("the node %q takes no value", shown)
	case []any:
		if value == "" {
			return nil
		}
		if !has(old, value) {
			parent[name] = append(old, value)
		}
		return nil
	case string:
		if value == "" {
			return fmt.Errorf("the leaf %q takes a value", shown)
		}
		parent[name] = value
		return nil
	}
	if kind, known := r.kindOf(path); known {
		switch kind {
		case catalog.KindTag:
			parent[name] = map[string]any{}
			return nil
		case catalog.KindMulti:
			parent[name] = []any{value}
			return nil
		case catalog.KindLeaf:
			parent[name] = value
			return nil
		}
	}
	if value == "" {
		parent[name] = map[string]any{}
		return nil
	}
	parent[name] = value
	return nil
}

// remove applies one delete command: a node name or one value of a multi
// node. Deleting what is not there succeeds, as on a router.
func (r *Router) remove(path []string) {
	name := path[len(path)-1]
	if parent, ok := r.nodeAt(path[:len(path)-1]); ok {
		if _, found := parent[name]; found {
			delete(parent, name)
			r.prune(path[:len(path)-1])
			return
		}
	}
	if len(path) >= 2 {
		owner := path[len(path)-2]
		if holder, ok := r.nodeAt(path[:len(path)-2]); ok {
			if list, isList := holder[owner].([]any); isList && has(list, name) {
				if kept := without(list, name); len(kept) == 0 {
					delete(holder, owner)
					r.prune(path[:len(path)-2])
				} else {
					holder[owner] = kept
				}
			}
		}
	}
}

// prune removes nodes left empty by a delete, as the router does. The value
// of a tag node is kept even when empty. Without a catalog nothing is pruned:
// a tag value cannot be told from any other node.
func (r *Router) prune(path []string) {
	if r.kind == nil {
		return
	}
	for len(path) >= 1 {
		node, ok := r.lookup(path)
		if !ok {
			return
		}
		empty, isObject := node.(map[string]any)
		if !isObject || len(empty) > 0 {
			return
		}
		if len(path) > 1 {
			if kind, isTagValue := r.kindOf(path[:len(path)-1]); isTagValue && kind == catalog.KindTag {
				return
			}
		}
		parent, ok := r.nodeAt(path[:len(path)-1])
		if !ok {
			return
		}
		delete(parent, path[len(path)-1])
		path = path[:len(path)-1]
	}
}

func (r *Router) kindOf(path []string) (catalog.Kind, bool) {
	if r.kind == nil {
		return "", false
	}
	return r.kind(path)
}

// make returns the parent at path, creating the nodes on the way as a set does.
func (r *Router) make(path []string) (map[string]any, error) {
	node := r.conf
	for i, p := range path {
		switch next := node[p].(type) {
		case map[string]any:
			node = next
		case nil:
			fresh := map[string]any{}
			node[p] = fresh
			node = fresh
		default:
			return nil, fmt.Errorf("the node %q takes no children", strings.Join(path[:i+1], " "))
		}
	}
	return node, nil
}

// nodeAt returns the node at path if there is one, making nothing.
func (r *Router) nodeAt(path []string) (map[string]any, bool) {
	node, ok := r.lookup(path)
	if !ok {
		return nil, false
	}
	m, ok := node.(map[string]any)
	return m, ok
}

// lookup returns what is under path, if anything.
func (r *Router) lookup(path []string) (any, bool) {
	var node any = r.conf
	for _, p := range path {
		m, ok := node.(map[string]any)
		if !ok {
			return nil, false
		}
		if node, ok = m[p]; !ok {
			return nil, false
		}
	}
	return node, true
}

func (r *Router) snapshot() map[string]any { return clone(r.conf) }

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch v := v.(type) {
		case map[string]any:
			out[k] = clone(v)
		case []any:
			out[k] = append([]any(nil), v...)
		default:
			out[k] = v
		}
	}
	return out
}

func has(values []any, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

func without(values []any, v string) []any {
	var kept []any
	for _, x := range values {
		if x != v {
			kept = append(kept, x)
		}
	}
	return kept
}

func touchesHTTPS(ops []vyosapi.Operation) bool {
	for _, op := range ops {
		if len(op.Path) >= 2 && op.Path[0] == "service" && op.Path[1] == "https" {
			return true
		}
	}
	return false
}

// form reads the API key and the operation out of a request.
func form(req *http.Request) (key string, data json.RawMessage, ok bool) {
	mediatype, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediatype != "multipart/form-data" {
		return "", nil, false
	}
	mr := multipart.NewReader(req.Body, params["boundary"])
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return key, data, true
		}
		if err != nil {
			return "", nil, false
		}
		b, _ := io.ReadAll(part)
		switch part.FormName() {
		case "key":
			key = string(b)
		case "data":
			data = json.RawMessage(b)
		}
	}
}
