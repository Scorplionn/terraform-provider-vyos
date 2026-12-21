// Copyright (c) 2026 Konstantin Satvaldyev
// SPDX-License-Identifier: MIT

package vyosapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// call is one request as the fake router received it.
type call struct {
	method    string
	endpoint  string
	userAgent string
	key       string
	data      json.RawMessage
}

// fakeAPI stands in for a router. h decides what to answer; the returned
// counter is the greatest number of requests that were in flight at once.
func fakeAPI(t *testing.T, h func(w http.ResponseWriter, c call)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	return fakeAPIWith(t, nil, nil, h)
}

// fakeAPIWith is fakeAPI for a router that presents the given certificate
// and key in PEM form, as routers with a certificate of their own do.
func fakeAPIWith(t *testing.T, certPEM, keyPEM []byte, h func(w http.ResponseWriter, c call)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var inflight, peak atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			m := peak.Load()
			if n <= m || peak.CompareAndSwap(m, n) {
				break
			}
		}

		c := call{method: r.Method, endpoint: r.URL.Path, userAgent: r.Header.Get("User-Agent")}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			mediatype, params, err := mime.ParseMediaType(ct)
			if err != nil || mediatype != "multipart/form-data" {
				http.Error(w, "expected a multipart form", http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			for {
				part, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					http.Error(w, "broken multipart body: "+err.Error(), http.StatusBadRequest)
					return
				}
				body, _ := io.ReadAll(part)
				switch part.FormName() {
				case "key":
					c.key = string(body)
				case "data":
					c.data = json.RawMessage(body)
				}
			}
		}
		h(w, c)
	}))
	if certPEM != nil {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("test certificate: %v", err)
		}
		// httptest leaves the certificates that are already set in place.
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	}
	// A client that refuses the certificate is the point of some tests;
	// the server's complaint about it is not worth a line each time.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &peak
}

// selfSigned makes a certificate nothing trusts by default, the way a
// router's own certificate is. Without isCA it is a plain server
// certificate. dnsNames and ips become the names it is made out to.
func selfSigned(t *testing.T, isCA bool, dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "router.example"},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func answer(w http.ResponseWriter, status int, env envelope) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(env)
}

func ok(w http.ResponseWriter, data string) {
	answer(w, http.StatusOK, envelope{Success: true, Data: json.RawMessage(data)})
}

func fail(w http.ResponseWriter, status int, msg string) {
	answer(w, status, envelope{Error: msg})
}

// newClient builds a client that trusts the fake router.
func newClient(t *testing.T, srv *httptest.Server, mutate func(*Options)) *Client {
	t.Helper()
	cert := srv.Certificate()
	opt := Options{
		APIKey: "key",
		CACert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
	}
	if mutate != nil {
		mutate(&opt)
	}
	c, err := New(srv.URL, opt)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return c
}

// wantRequest checks the request the router received. The operation is
// compared as JSON: the order of its keys is nothing either side depends on.
func wantRequest(t *testing.T, c call, method, endpoint, wantData string) {
	t.Helper()
	if c.method != method || c.endpoint != endpoint {
		t.Errorf("got %s %s, want %s %s", c.method, c.endpoint, method, endpoint)
	}
	if c.key != "key" {
		t.Errorf("key = %q, want %q", c.key, "key")
	}
	var got, want any
	if err := json.Unmarshal(c.data, &got); err != nil {
		t.Errorf("data is not JSON: %s", c.data)
		return
	}
	if err := json.Unmarshal([]byte(wantData), &want); err != nil {
		t.Fatalf("the test's wantData is not JSON: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("data = %s, want %s", c.data, wantData)
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		mutate  func(*Options)
		wantErr string
	}{
		{name: "with port", url: "https://192.0.2.10:8443"},
		{name: "trailing slash", url: "https://192.0.2.10/"},
		{name: "no scheme", url: "192.0.2.10", wantErr: "no scheme or host"},
		{name: "unsupported scheme", url: "ftp://192.0.2.10", wantErr: "unsupported"},
		{name: "with a path", url: "https://192.0.2.10/api", wantErr: "must not have a path"},
		{name: "empty key", url: "https://192.0.2.10", mutate: func(o *Options) { o.APIKey = "" }, wantErr: "key is empty"},
		{name: "not a certificate", url: "https://192.0.2.10",
			mutate: func(o *Options) { o.CACert = []byte("not pem") }, wantErr: "no PEM certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opt := Options{APIKey: "key"}
			if tt.mutate != nil {
				tt.mutate(&opt)
			}
			_, err := New(tt.url, opt)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("New() error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("New() error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestUnencrypted(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"https://192.0.2.10", false},
		{"http://192.0.2.10:8080", true},
		{"http://router.example", true},
		// A tunnel ends here, and carries the key the rest of the way.
		{"http://127.0.0.1:8443", false},
		{"http://[::1]:8443", false},
		{"http://localhost:8443", false},
	}
	for _, tt := range tests {
		c, err := New(tt.url, Options{APIKey: "key"})
		if err != nil {
			t.Fatalf("New(%q) error: %v", tt.url, err)
		}
		if got := c.Unencrypted(); got != tt.want {
			t.Errorf("Unencrypted() for %s = %v, want %v", tt.url, got, tt.want)
		}
	}
}

func TestInfo(t *testing.T) {
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		if c.method != http.MethodGet || c.endpoint != "/info" {
			t.Errorf("got %s %s, want GET /info", c.method, c.endpoint)
		}
		if c.key != "" {
			t.Errorf("/info carried a key; it is the one endpoint that needs none")
		}
		ok(w, `{"version":"1.5.1","hostname":"vyos","banner":"Welcome"}`)
	})
	info, err := newClient(t, srv, nil).Info(context.Background())
	if err != nil {
		t.Fatalf("Info() error: %v", err)
	}
	if info.Version != "1.5.1" || info.Hostname != "vyos" {
		t.Errorf("Info() = %+v, want version 1.5.1 and hostname vyos", info)
	}
}

func TestInfoNotTheAPI(t *testing.T) {
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>login</html>"))
	})
	_, err := newClient(t, srv, nil).Info(context.Background())
	if err == nil || !strings.Contains(err.Error(), "is not the VyOS API") {
		t.Errorf("Info() error = %v, want one saying it is not the VyOS API", err)
	}
}

func TestShow(t *testing.T) {
	tests := []struct {
		name     string
		path     []string
		wantData string
	}{
		{"subtree", []string{"system", "host-name"}, `{"op":"showConfig","path":["system","host-name"]}`},
		{"whole configuration", nil, `{"op":"showConfig","path":[]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
				wantRequest(t, c, http.MethodPost, "/retrieve", tt.wantData)
				ok(w, `{"host-name":"vyos"}`)
			})
			got, err := newClient(t, srv, nil).Show(context.Background(), tt.path)
			if err != nil {
				t.Fatalf("Show() error: %v", err)
			}
			if string(got) != `{"host-name":"vyos"}` {
				t.Errorf("Show() = %s, want the router's JSON as is", got)
			}
		})
	}
}

func TestShowPathEmpty(t *testing.T) {
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		fail(w, http.StatusBadRequest, "Configuration under specified path is empty")
	})
	_, err := newClient(t, srv, nil).Show(context.Background(), []string{"firewall", "ipv4", "forward"})
	if !errors.Is(err, ErrPathEmpty) {
		t.Errorf("Show() error = %v, want ErrPathEmpty", err)
	}
}

func TestShowErrors(t *testing.T) {
	tests := []struct {
		name   string
		answer func(w http.ResponseWriter)
		status int
		want   string
	}{
		{"unknown path", func(w http.ResponseWriter) {
			fail(w, http.StatusBadRequest, "Configuration path: [system host-nosuch] is not valid")
		}, 400, "is not valid"},
		{"API error with HTTP 200", func(w http.ResponseWriter) {
			answer(w, http.StatusOK, envelope{Error: "something went wrong"})
		}, 200, "something went wrong"},
		{"wrong key", func(w http.ResponseWriter) {
			fail(w, http.StatusUnauthorized, "Valid API key is required")
		}, 401, "rejected the API key"},
		{"address not allowed", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
		}, 403, "allow-client"},
		{"not JSON", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
		}, 502, "502 Bad Gateway"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) { tt.answer(w) })
			_, err := newClient(t, srv, nil).Show(context.Background(), []string{"system", "host-name"})
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("Show() error = %v, want *Error", err)
			}
			if errors.Is(err, ErrPathEmpty) {
				t.Error("Show() error is ErrPathEmpty; only the documented empty-path answer may be")
			}
			if apiErr.StatusCode != tt.status || !strings.Contains(apiErr.Message, tt.want) {
				t.Errorf("Show() error = %v, want status %d and a message containing %q", err, tt.status, tt.want)
			}
		})
	}
}

func TestConfigure(t *testing.T) {
	ops := []Operation{
		{Op: "set", Path: []string{"interfaces", "dummy", "dum0", "address"}, Value: "10.0.0.1/24"},
		{Op: "delete", Path: []string{"interfaces", "dummy", "dum0", "address", "10.0.0.2/24"}},
		{Op: "set", Path: []string{"interfaces", "dummy", "dum0", "disable"}},
	}
	var requests atomic.Int32
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		requests.Add(1)
		wantRequest(t, c, http.MethodPost, "/configure",
			`[{"op":"set","path":["interfaces","dummy","dum0","address"],"value":"10.0.0.1/24"},`+
				`{"op":"delete","path":["interfaces","dummy","dum0","address","10.0.0.2/24"]},`+
				`{"op":"set","path":["interfaces","dummy","dum0","disable"]}]`)
		ok(w, `null`)
	})
	c := newClient(t, srv, nil)
	data, err := c.Configure(context.Background(), ops)
	if err != nil {
		t.Fatalf("Configure() error: %v", err)
	}
	if CommitDeferred(data) {
		t.Errorf("CommitDeferred(%s) = true for a plain commit", data)
	}
	if data, err := c.Configure(context.Background(), nil); err != nil || data != nil {
		t.Errorf("Configure(nil) = %s, %v, want nothing sent and no answer", data, err)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("router saw %d requests, want 1: an empty operation list is not sent", got)
	}
}

func TestCommitDeferred(t *testing.T) {
	tests := []struct {
		name string
		data string
		want bool
	}{
		{"deferred", `"commit will be called in the background"`, true},
		{"plain", `""`, false},
		{"nothing", `null`, false},
		{"not a string", `{"anything":"else"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) { ok(w, tt.data) })
			data, err := newClient(t, srv, nil).Configure(context.Background(),
				[]Operation{{Op: "set", Path: []string{"service", "https", "port"}, Value: "8443"}})
			if err != nil {
				t.Fatalf("Configure() error: %v", err)
			}
			if got := CommitDeferred(data); got != tt.want {
				t.Errorf("CommitDeferred(%s) = %v, want %v", data, got, tt.want)
			}
		})
	}
}

func TestConfigureRejected(t *testing.T) {
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		fail(w, http.StatusOK, "Configuration path: [interfaces ethernet eth0 mtu] must be a valid MTU")
	})
	_, err := newClient(t, srv, nil).Configure(context.Background(),
		[]Operation{{Op: "set", Path: []string{"interfaces", "ethernet", "eth0", "mtu"}, Value: "abc"}})
	if err == nil || !strings.Contains(err.Error(), "valid MTU") {
		t.Errorf("Configure() error = %v, want the router's message", err)
	}
}

func TestConfigFile(t *testing.T) {
	tests := []struct {
		name string
		call func(c *Client, ctx context.Context) error
		want string
	}{
		{"save", func(c *Client, ctx context.Context) error { return c.Save(ctx) }, `{"op":"save"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
				wantRequest(t, c, http.MethodPost, "/config-file", tt.want)
				ok(w, `""`)
			})
			if err := tt.call(newClient(t, srv, nil), context.Background()); err != nil {
				t.Fatalf("error: %v", err)
			}
		})
	}
}

func TestGateSerializesRequests(t *testing.T) {
	srv, peak := fakeAPI(t, func(w http.ResponseWriter, c call) {
		time.Sleep(20 * time.Millisecond)
		ok(w, `"vyos"`)
	})
	c := newClient(t, srv, nil)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Show(context.Background(), []string{"system", "host-name"}); err != nil {
				t.Errorf("Show() error: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := peak.Load(); got != 1 {
		t.Errorf("up to %d requests were in flight at once, want 1", got)
	}
}

func TestGateGivesUpWhenContextEnds(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
		entered <- struct{}{}
		<-release
		ok(w, `"vyos"`)
	})
	c := newClient(t, srv, nil)

	// The first request holds the gate until released.
	first := make(chan error, 1)
	go func() {
		_, err := c.Show(context.Background(), []string{"system", "host-name"})
		first <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first request never reached the router")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Show(ctx, []string{"system", "host-name"})
	close(release)
	if err == nil || !strings.Contains(err.Error(), "waiting for the queue") {
		t.Errorf("Show() error = %v, want one about the queue", err)
	}
	if waited := time.Since(start); waited > 500*time.Millisecond {
		t.Errorf("waited %v for a context that ended after 20ms", waited)
	}
	if err := <-first; err != nil {
		t.Errorf("first Show() error: %v", err)
	}
}

func TestTLS(t *testing.T) {
	// Independently made certificates: httptest gives every server the
	// same one, which would make "another router's certificate" a test of
	// nothing.
	otherCert, _ := selfSigned(t, true, nil, nil)
	// A router's own server certificate, made out to the address it is
	// reached by in this test.
	leafCert, leafKey := selfSigned(t, false, nil, []net.IP{net.ParseIP("127.0.0.1")})
	// A certificate made out to a name, reached by its address.
	nameCert, nameKey := selfSigned(t, false, []string{"router.example"}, nil)

	answer := func(w http.ResponseWriter, c call) { ok(w, `"vyos"`) }

	tests := []struct {
		name   string
		srv    *httptest.Server
		mutate func(*Options)
		wantOK bool
	}{
		{"trusted by the pinned certificate", fakeRouter(t, answer), nil, true},
		{"trusted by a pinned certificate that is not a CA",
			fakeRouterWith(t, leafCert, leafKey, answer), nil, true},
		{"untrusted: no CA given",
			fakeRouter(t, answer), func(o *Options) { o.CACert = nil }, false},
		{"untrusted: another router's certificate",
			fakeRouter(t, answer), func(o *Options) { o.CACert = otherCert }, false},
		{"pinned, but made out to a name the URL does not carry",
			fakeRouterWith(t, nameCert, nameKey, answer), func(o *Options) { o.CACert = nameCert }, false},
		{"pinned and reached under its name through ServerName",
			fakeRouterWith(t, nameCert, nameKey, answer),
			func(o *Options) { o.CACert = nameCert; o.ServerName = "router.example" }, true},
		{"verification switched off",
			fakeRouter(t, answer), func(o *Options) { o.CACert = nil; o.InsecureSkipVerify = true }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newClient(t, tt.srv, tt.mutate).Show(context.Background(), []string{"system", "host-name"})
			if tt.wantOK {
				if err != nil {
					t.Errorf("Show() error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Errorf("Show() error = %v, want a certificate verification failure", err)
			}
		})
	}
}

func fakeRouter(t *testing.T, h func(w http.ResponseWriter, c call)) *httptest.Server {
	t.Helper()
	srv, _ := fakeAPI(t, h)
	return srv
}

func fakeRouterWith(t *testing.T, certPEM, keyPEM []byte, h func(w http.ResponseWriter, c call)) *httptest.Server {
	t.Helper()
	srv, _ := fakeAPIWith(t, certPEM, keyPEM, h)
	return srv
}

func TestUserAgent(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*Options)
		want string
	}{
		{"default", nil, "terraform-provider-vyos"},
		{"set", func(o *Options) { o.UserAgent = "terraform-provider-vyos/1.2.3" }, "terraform-provider-vyos/1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := fakeAPI(t, func(w http.ResponseWriter, c call) {
				if c.userAgent != tt.want {
					t.Errorf("User-Agent = %q, want %q", c.userAgent, tt.want)
				}
				ok(w, `"vyos"`)
			})
			if _, err := newClient(t, srv, tt.mut).Show(context.Background(), []string{"system", "host-name"}); err != nil {
				t.Errorf("Show() error: %v", err)
			}
		})
	}
}
