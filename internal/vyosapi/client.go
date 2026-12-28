// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

// Package vyosapi is a client for the VyOS HTTPS API.
// Every request is a multipart form with the API key and the operation as JSON.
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
	"sort"
	"strings"
	"time"
)

// ErrPathEmpty is returned by Show for a valid path with nothing configured
// under it: the API answers HTTP 400, which here is a normal outcome.
var ErrPathEmpty = errors.New("no configuration under the path")

// pathEmptyText is how the router words ErrPathEmpty.
const pathEmptyText = "Configuration under specified path is empty"

// Options configures a Client.
type Options struct {
	// APIKey authenticates every request but Info.
	APIKey string

	// CACert is a PEM certificate or chain to verify the router with;
	// nil means the system roots.
	CACert []byte

	// ServerName is the name the router's certificate must be made out to
	// when it differs from the URL host.
	ServerName string

	// InsecureSkipVerify turns certificate verification off; the API key
	// then travels readable to anyone on the path.
	InsecureSkipVerify bool

	// Timeout bounds /retrieve and /info requests; defaults to DefaultTimeout.
	Timeout time.Duration

	// ConfigureTimeout bounds /configure and /config-file requests; a commit
	// may take minutes. Defaults to DefaultConfigureTimeout.
	ConfigureTimeout time.Duration

	UserAgent string
}

// Defaults for Options.
const (
	DefaultTimeout          = 30 * time.Second
	DefaultConfigureTimeout = 5 * time.Minute
)

// Client talks to one router. Requests pass one gate, one at a time:
// VyOS refuses a second session while a commit runs.
type Client struct {
	base *url.URL
	key  string
	ua   string

	gate chan struct{}

	// fast is for reads, slow for anything that commits.
	fast, slow *http.Client
}

// New builds a client for the router at baseURL, such as "https://192.0.2.10:8443".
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
		// Opt-in only; the caveat is documented on the option.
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
			// A router silent on TCP for a few seconds is not there.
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

// Unencrypted reports whether the API key travels in the clear:
// an http URL to a non-loopback host; loopback stands for a tunnel or test.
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

// Key returns the API key, so the provider can tell when a change removes it.
func (c *Client) Key() string { return c.key }

// KeyRejected reports whether the API rejected the key (HTTP 401), as when
// it is no longer among the router's service https api keys.
func KeyRejected(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

// Operation is one command of a configure request.
type Operation struct {
	// Op is "set", "delete" or "comment".
	Op string `json:"op"`
	// Path is the configuration path; tag node values and multi node values
	// are part of it, as the CLI writes them.
	Path []string `json:"path"`
	// Value is the leaf value, omitted when empty.
	Value string `json:"value,omitempty"`
}

// Error is a failed request; StatusCode is 0 when it never reached the router.
type Error struct {
	// StatusCode is the HTTP status code, or 0.
	StatusCode int
	// Endpoint is the API endpoint called.
	Endpoint string
	// Message is the router's message or the transport error.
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

// send performs the request; the gate is already held.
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
		// 401 is the API rejecting the key; 403 is nginx refusing the caller's
		// address (service https allow-client) before the API sees anything.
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

// explainStatus names the cause of a status code and appends the router's message.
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

// Info returns the router's version and hostname; the one endpoint that
// needs no key, so reachability can be probed without a credential.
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

// Show returns the configuration subtree under path as the API sends it;
// an empty path is the whole configuration. A valid, unconfigured path
// yields ErrPathEmpty.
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

// Configure applies the operations as one request, hence one commit.
// An empty list is not sent; the router's answer is returned as is.
func (c *Client) Configure(ctx context.Context, ops []Operation) (json.RawMessage, error) {
	if len(ops) == 0 {
		return nil, nil
	}
	var data json.RawMessage
	err := c.post(ctx, c.slow, "/configure", ops, &data)
	if err != nil {
		// The router's answer may repeat a value that was sent: what the
		// operations carry is not for people to read.
		if e, is := err.(*Error); is {
			e.Message = redactValues(e.Message, ops)
		}
	}
	return data, err
}

// redactValues replaces every value the operations carry, longest first, with
// (sensitive value): the router may quote one in its answer.
func redactValues(message string, ops []Operation) string {
	var values []string
	for _, op := range ops {
		if op.Value != "" {
			values = append(values, op.Value)
		}
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, v := range values {
		message = strings.ReplaceAll(message, v, "(sensitive value)")
	}
	return message
}

// deferredCommitText is how the router reports a commit deferred to a
// background task; it happens when the commit restarts the API itself,
// as any change under service https does.
const deferredCommitText = "commit will be called in the background"

// CommitDeferred reports whether the router deferred the commit to a background task.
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
