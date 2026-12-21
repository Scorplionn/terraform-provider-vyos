// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package vyosapi is a client for the VyOS HTTPS API.
//
// The client sends the documented form of every request: a multipart form
// with the API key and the operation as JSON. It never opens any channel to
// the router other than the API itself.
package vyosapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrPathEmpty is returned by Show for a path that is valid in the schema
// but has no configuration under it. The API answers such a request with
// HTTP 400, yet for the caller it is the normal "nothing is here", not a
// failure.
var ErrPathEmpty = errors.New("no configuration under the path")

// pathEmptyText is how the router words ErrPathEmpty.
const pathEmptyText = "Configuration under specified path is empty"

// Options configures a Client.
type Options struct {
	// APIKey authenticates every request but Info.
	APIKey string

	// CACert is a PEM-encoded certificate, or chain, the router's
	// certificate is verified against. When nil, the system roots are
	// used.
	CACert []byte

	// ServerName is the name the router's certificate must be made out
	// to, when it differs from the host of the URL: the URL may carry an
	// address while the certificate carries a name.
	ServerName string

	// InsecureSkipVerify turns verification of the router's certificate
	// off. The API key then travels over a connection anyone on the path
	// can read.
	InsecureSkipVerify bool

	// Timeout bounds one request to /retrieve and /info. Defaults to
	// DefaultTimeout.
	Timeout time.Duration

	// ConfigureTimeout bounds one request to /configure, /config-file and
	// the like: a commit may legitimately take minutes. Defaults to
	// DefaultConfigureTimeout.
	ConfigureTimeout time.Duration

	// UserAgent is sent as the User-Agent header.
	UserAgent string
}

// Defaults for Options.
const (
	DefaultTimeout          = 30 * time.Second
	DefaultConfigureTimeout = 5 * time.Minute
)

// Client talks to one router.
//
// Every request passes through one gate, so requests from the parallel
// resource operations of a Terraform run reach the router one at a time.
// VyOS commits one change at a time, and a second session arriving while
// the first is being committed is refused.
type Client struct {
	base *url.URL
	key  string
	ua   string

	gate chan struct{}

	// fast is for reads, slow for anything that commits.
	fast, slow *http.Client
}

// New builds a client for the router at baseURL, such as
// "https://192.0.2.10:8443".
func New(baseURL string, opt Options) (*Client, error) {
	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("vyos api url: %w", err)
	}
	if base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("vyos api url: %q has no scheme or host", baseURL)
	}
	if base.Scheme != "https" && base.Scheme != "http" {
		return nil, fmt.Errorf("vyos api url: %q: unsupported scheme %q, want https", baseURL, base.Scheme)
	}
	if base.Path != "" && base.Path != "/" {
		return nil, fmt.Errorf("vyos api url: %q must not have a path", baseURL)
	}
	base.Path = ""
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	if opt.APIKey == "" {
		return nil, fmt.Errorf("vyos api key is empty")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.ConfigureTimeout <= 0 {
		opt.ConfigureTimeout = DefaultConfigureTimeout
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "terraform-provider-vyos"
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: opt.ServerName,
		// Only when the user asked for it; the warning is on the argument.
		InsecureSkipVerify: opt.InsecureSkipVerify, //nolint:gosec // opt-in, documented
	}
	if len(opt.CACert) != 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(opt.CACert) {
			return nil, fmt.Errorf("vyos api certificate: no PEM certificate found")
		}
		tlsCfg.RootCAs = pool
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			// A router that does not answer TCP within a few seconds is
			// not there; waiting longer only hides that.
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: opt.ConfigureTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
	}

	return &Client{
		base: base,
		key:  opt.APIKey,
		ua:   opt.UserAgent,
		gate: make(chan struct{}, 1),
		fast: &http.Client{Transport: tr, Timeout: opt.Timeout},
		slow: &http.Client{Transport: tr, Timeout: opt.ConfigureTimeout},
	}, nil
}

// Unencrypted reports whether the API key travels in the clear: the
// address says http, and the router is not this machine. Plain HTTP to a
// loopback address is what a tunnel to the router, or a test, uses, and
// the tunnel carries the key the rest of the way.
func (c *Client) Unencrypted() bool {
	if c.base.Scheme != "http" {
		return false
	}
	host := c.base.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return !strings.EqualFold(host, "localhost")
}

// Key is the key every request is signed with. The provider asks for it to
// tell whether a change takes the router's node of this very key away.
func (c *Client) Key() string { return c.key }

// KeyRejected reports whether the router refused the API key, as it does
// once the key is not among the router's service https api keys any more.
func KeyRejected(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

// Operation is one command of a configure request.
type Operation struct {
	// Op is "set", "delete" or "comment".
	Op string `json:"op"`
	// Path is the configuration path. The value of a tag node and one
	// value of a multi node are part of the path, the way the CLI writes
	// them.
	Path []string `json:"path"`
	// Value is the value of a leaf. It is omitted when empty.
	Value string `json:"value,omitempty"`
}

// Error is a failed request. It is returned for an error answer from the
// router and for a request that did not reach it; StatusCode is 0 in the
// latter case.
type Error struct {
	// StatusCode is the HTTP status code, or 0.
	StatusCode int
	// Endpoint is the API endpoint that was called.
	Endpoint string
	// Message is what the router said, or the transport error.
	Message string
}

func (e *Error) Error() string {
	if e.StatusCode == 0 {
		return fmt.Sprintf("vyos api %s: %s", e.Endpoint, e.Message)
	}
	return fmt.Sprintf("vyos api %s: HTTP %d: %s", e.Endpoint, e.StatusCode, e.Message)
}

// envelope is the JSON body of every answer.
type envelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
}

// acquire takes the gate, giving up when ctx is done.
func (c *Client) acquire(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("vyos api: waiting for the queue: %w", ctx.Err())
	}
}

func (c *Client) release() { <-c.gate }

// form encodes the request the way the documented curl examples do.
func form(key string, data []byte) (string, io.Reader, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("key", key); err != nil {
		return "", nil, err
	}
	if err := w.WriteField("data", string(data)); err != nil {
		return "", nil, err
	}
	if err := w.Close(); err != nil {
		return "", nil, err
	}
	return w.FormDataContentType(), &buf, nil
}

// post sends one authenticated request through the gate.
func (c *Client) post(ctx context.Context, hc *http.Client, endpoint string, data any, out any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("vyos api %s: encode request: %w", endpoint, err)
	}
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()

	return c.send(ctx, hc, endpoint, body, out)
}

// send performs the request. The gate is already held.
func (c *Client) send(ctx context.Context, hc *http.Client, endpoint string, body []byte, out any) error {
	contentType, reqBody, err := form(c.key, body)
	if err != nil {
		return fmt.Errorf("vyos api %s: encode form: %w", endpoint, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+endpoint, reqBody)
	if err != nil {
		return fmt.Errorf("vyos api %s: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", c.ua)

	resp, err := hc.Do(req)
	if err != nil {
		return &Error{Endpoint: endpoint, Message: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return &Error{Endpoint: endpoint, Message: fmt.Sprintf("read response: %v", err)}
	}

	var env envelope
	_ = json.Unmarshal(raw, &env) // a non-JSON body is reported below with its status

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		// These two come from different layers and mean different things:
		// 401 is the API rejecting the key, 403 is nginx refusing the
		// caller's address before the API sees anything.
		return &Error{StatusCode: resp.StatusCode, Endpoint: endpoint,
			Message: explainStatus(resp.StatusCode, messageOrBody(env.Error, raw))}
	case resp.StatusCode < 200 || resp.StatusCode >= 300 || !env.Success:
		return &Error{StatusCode: resp.StatusCode, Endpoint: endpoint, Message: messageOrBody(env.Error, raw)}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("vyos api %s: decode response: %w", endpoint, err)
	}
	return nil
}

// maxResponse caps how much of an answer is read.
const maxResponse = 64 << 20

func messageOrBody(msg string, body []byte) string {
	if msg != "" {
		return msg
	}
	return strings.TrimSpace(string(body))
}

// explainStatus names the cause the status code stands for and keeps what
// the router said after it.
func explainStatus(code int, msg string) string {
	var cause string
	switch code {
	case http.StatusUnauthorized:
		cause = "the router rejected the API key (HTTP 401)"
	case http.StatusForbidden:
		cause = "the router refused the request before it reached the API (HTTP 403); the caller's address is not in service https allow-client"
	default:
		return msg
	}
	if msg == "" {
		return cause
	}
	return cause + ": " + msg
}

// Info is what the router reports about itself.
type Info struct {
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
}

// Info returns the router's version and hostname. It is the one endpoint
// that needs no key, so it also tells a reachable router from an
// unreachable one without a credential in the way.
func (c *Client) Info(ctx context.Context) (Info, error) {
	var info Info
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.String()+"/info?version=1&hostname=1", nil)
	if err != nil {
		return info, fmt.Errorf("vyos api /info: %w", err)
	}
	req.Header.Set("User-Agent", c.ua)
	resp, err := c.fast.Do(req)
	if err != nil {
		return info, &Error{Endpoint: "/info", Message: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return info, &Error{Endpoint: "/info", Message: fmt.Sprintf("read response: %v", err)}
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return info, fmt.Errorf("vyos api /info: HTTP %d is not the VyOS API: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || !env.Success {
		return info, &Error{StatusCode: resp.StatusCode, Endpoint: "/info", Message: messageOrBody(env.Error, raw)}
	}
	if err := json.Unmarshal(env.Data, &info); err != nil {
		return info, fmt.Errorf("vyos api /info: decode response: %w", err)
	}
	return info, nil
}

// Show returns the configuration subtree under path as the JSON the API
// sends it. An empty path returns the whole configuration.
//
// A path that is valid but unconfigured yields ErrPathEmpty.
func (c *Client) Show(ctx context.Context, path []string) (json.RawMessage, error) {
	var data json.RawMessage
	err := c.retrieve(ctx, map[string]any{"op": "showConfig", "path": sliceOrEmpty(path)}, &data)
	if err != nil {
		var apiErr *Error
		if errors.As(err, &apiErr) && strings.Contains(apiErr.Message, pathEmptyText) {
			return nil, ErrPathEmpty
		}
		return nil, err
	}
	return data, nil
}

func (c *Client) retrieve(ctx context.Context, op map[string]any, out any) error {
	return c.post(ctx, c.fast, "/retrieve", op, out)
}

// Configure applies the operations as one request and, thereby, one
// commit. An empty list is not sent. What the router answered is returned
// as is: a commit that restarts the API is deferred by VyOS to a background
// task, and the router says so in the answer (see CommitDeferred).
func (c *Client) Configure(ctx context.Context, ops []Operation) (json.RawMessage, error) {
	if len(ops) == 0 {
		return nil, nil
	}
	var data json.RawMessage
	err := c.post(ctx, c.slow, "/configure", ops, &data)
	return data, err
}

// deferredCommitText is how the router says that the commit is running in
// the background: it happens for a commit that restarts the API itself,
// such as any change under service https.
const deferredCommitText = "commit will be called in the background"

// CommitDeferred reports whether the router deferred the commit of a
// configure request to a background task, by the answer it gave.
func CommitDeferred(data json.RawMessage) bool {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return false
	}
	return strings.Contains(text, deferredCommitText)
}

// Save writes the running configuration to its startup file.
func (c *Client) Save(ctx context.Context) error {
	return c.post(ctx, c.slow, "/config-file", map[string]any{"op": "save"}, nil)
}

// sliceOrEmpty sends an empty path as [], not as null.
func sliceOrEmpty(path []string) []string {
	if path == nil {
		return []string{}
	}
	return path
}
