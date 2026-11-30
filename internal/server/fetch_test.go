package server

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/butialabs/proxywi/internal/storage"
	"github.com/butialabs/proxywi/internal/tunnel"
	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/bcrypt"
)

func TestFetchRequestHeaders(t *testing.T) {
	in := http.Header{}
	in.Set("Authorization", "Basic xxx")
	in.Set("X-Forwarded-For", "1.2.3.4")
	in.Set("Cf-Connecting-Ip", "1.2.3.4")
	in.Set("Connection", "keep-alive, X-Secret")
	in.Set("X-Secret", "1")
	in.Set("Accept-Language", "pt-BR")
	in.Set("Cookie", "a=b")

	h := fetchRequestHeaders(in)
	for _, name := range []string{"Authorization", "X-Forwarded-For", "Cf-Connecting-Ip", "Connection", "X-Secret"} {
		if h.Get(name) != "" {
			t.Errorf("%s should be dropped", name)
		}
	}
	if h.Get("Accept-Language") != "pt-BR" || h.Get("Cookie") != "a=b" {
		t.Errorf("caller headers not forwarded: %v", h)
	}
	if !strings.Contains(h.Get("User-Agent"), "Chrome/") {
		t.Errorf("default UA not set: %q", h.Get("User-Agent"))
	}
}

func newFetchTestHandler(t *testing.T) *FetchHandler {
	t.Helper()
	ctx := t.Context()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if _, err := store.CreateUser(ctx, "u", string(hash)); err != nil {
		t.Fatalf("create user: %v", err)
	}

	a, b := net.Pipe()
	srvSess, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	agentSess, err := yamux.Server(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvSess.Close(); _ = agentSess.Close() })
	go func() {
		for {
			s, err := agentSess.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = s.Close() }()
				var req tunnel.ProxyRequest
				if err := tunnel.ReadJSONLine(bufio.NewReader(s), &req); err != nil {
					return
				}
				c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", req.Target)
				if err != nil {
					_ = tunnel.WriteJSONLine(s, tunnel.ProxyReply{Error: err.Error()})
					return
				}
				defer func() { _ = c.Close() }()
				_ = tunnel.WriteJSONLine(s, tunnel.ProxyReply{OK: true})
				go func() { _, _ = io.Copy(c, s) }()
				_, _ = io.Copy(s, c)
			}()
		}
	}()

	reg := NewRegistry()
	reg.Add(&Agent{ID: 1, Name: "test-agent", session: srvSess})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &FetchHandler{
		Registry: reg,
		Gate:     DefaultAuthGate(ctx, store, log, 1000, 60_000_000_000),
		Store:    store,
		Log:      log,
	}
}

func TestFetchAuthAndValidation(t *testing.T) {
	h := newFetchTestHandler(t)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/fetch?url=https://example.com/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no auth: got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/fetch?url=ftp://example.com/", nil)
	req.SetBasicAuth("u", "pw")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad scheme: got %d", rec.Code)
	}
}

func TestFetchPlainHTTP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.Header().Set("X-Seen-UA", r.Header.Get("User-Agent"))
		w.Header().Set("X-Seen-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("hello " + r.URL.Path))
	}))
	defer up.Close()

	h := newFetchTestHandler(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/fetch?url="+up.URL+"/redir", nil)
	req.SetBasicAuth("u", "pw")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusTeapot {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "hello /final" {
		t.Fatalf("body %q", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("X-Seen-UA"), "Chrome/") || rec.Header().Get("X-Seen-Auth") != "" {
		t.Fatalf("upstream saw UA=%q auth=%q", rec.Header().Get("X-Seen-UA"), rec.Header().Get("X-Seen-Auth"))
	}
	if !strings.HasSuffix(rec.Header().Get("X-Proxywi-Final-Url"), "/final") {
		t.Fatalf("final url %q", rec.Header().Get("X-Proxywi-Final-Url"))
	}
}

func TestFetchLive(t *testing.T) {
	if os.Getenv("PROXYWI_FETCH_LIVE") == "" {
		t.Skip("set PROXYWI_FETCH_LIVE=1 to hit real sites")
	}
	h := newFetchTestHandler(t)
	for _, u := range []string{"https://example.com/", "https://www.last.fm/music/Ghost"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/fetch?url="+u, nil)
		req.SetBasicAuth("u", "pw")
		h.ServeHTTP(rec, req)
		t.Logf("%s -> %d, %d bytes, final=%s", u, rec.Code, rec.Body.Len(), rec.Header().Get("X-Proxywi-Final-Url"))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d: %.300s", u, rec.Code, rec.Body.String())
		}
	}
}

func TestFetchBlocklist(t *testing.T) {
	h := newFetchTestHandler(t)
	h.Blocklist = NewBlocklist()
	h.Blocklist.Replace(map[string]bool{"blocked.example": true})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/fetch?url=https://blocked.example/", nil)
	req.SetBasicAuth("u", "pw")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked host: got %d %q", rec.Code, rec.Body.String())
	}
}

// Live check that uTLS + net/http negotiates HTTP/2 over the agent stream.
func TestFetchLiveHTTP2(t *testing.T) {
	if os.Getenv("PROXYWI_FETCH_LIVE") == "" {
		t.Skip("set PROXYWI_FETCH_LIVE=1 to hit real sites")
	}
	h := newFetchTestHandler(t)
	agent, _ := h.Registry.Get(1)
	tr := newAgentTransport(&agentDialer{agent: agent})
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	t.Logf("proto=%s status=%d\n%s", resp.Proto, resp.StatusCode, b)
	if resp.ProtoMajor != 2 {
		t.Errorf("expected HTTP/2, got %s", resp.Proto)
	}
}
