package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/butialabs/proxywi/internal/storage"
	"github.com/butialabs/proxywi/internal/tunnel"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

const (
	fetchTimeout      = 50 * time.Second
	fetchMaxRedirects = 10
	defaultFetchUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

// FetchHandler serves GET/POST /fetch?url=<url>
// Auth: "Authorization: Basic <user:pass>" with the same proxy credentials.
type FetchHandler struct {
	Registry  *Registry
	Gate      *AuthGate
	Store     *storage.Store
	Log       *slog.Logger
	Hub       *Hub
	Blocklist *Blocklist
}

var fetchDropRequestHeaders = []string{
	"Authorization", "Host", "Content-Length",
	"Forwarded", "Via", "X-Real-Ip", "True-Client-Ip", "Cdn-Loop",
}

var fetchDropRequestPrefixes = []string{"X-Forwarded-", "Cf-", "X-Proxywi-"}

func (f *FetchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="proxywi"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	u, authed := f.Gate.VerifyCredentials(ctx, user, pass)
	if !authed {
		w.Header().Set("WWW-Authenticate", `Basic realm="proxywi"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		f.logEvent(ctx, storage.ProxyEvent{Username: user, Outcome: "denied", OutcomeReason: "auth"})
		return
	}
	if !f.Gate.AllowProxyRequest(u.Username) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		f.logEvent(ctx, storage.ProxyEvent{UserID: u.ID, Username: u.Username, Outcome: "denied", OutcomeReason: "ratelimit"})
		return
	}

	target, err := url.Parse(r.URL.Query().Get("url"))
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		http.Error(w, "query parameter 'url' must be an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	target.Fragment = ""

	agent, err := f.Registry.PickNext()
	if err != nil {
		http.Error(w, "No upstream agent available", http.StatusBadGateway)
		f.logEvent(ctx, storage.ProxyEvent{UserID: u.ID, Username: u.Username, TargetHost: target.Host, Outcome: "failed", OutcomeReason: "no_agent"})
		return
	}
	ev := storage.ProxyEvent{UserID: u.ID, Username: u.Username, ClientID: agent.ID, ClientName: agent.Name, TargetHost: hostPort(target)}

	fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	var body io.Reader
	if r.ContentLength != 0 && r.Body != nil {
		body = r.Body
	}
	out, err := http.NewRequestWithContext(fctx, r.Method, target.String(), body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out.ContentLength = r.ContentLength
	out.Header = fetchRequestHeaders(r.Header)

	dialer := &agentDialer{agent: agent, blocklist: f.Blocklist}
	client := &http.Client{
		Transport: newAgentTransport(dialer),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= fetchMaxRedirects {
				return fmt.Errorf("stopped after %d redirects", fetchMaxRedirects)
			}
			return nil
		},
	}

	start := time.Now()
	resp, err := client.Do(out)
	if err != nil {
		status, reason := http.StatusBadGateway, "upstream"
		var be *blockedError
		switch {
		case errors.As(err, &be):
			status, reason = http.StatusForbidden, "blocklist"
		case errors.Is(err, context.DeadlineExceeded):
			status, reason = http.StatusGatewayTimeout, "timeout"
		}
		f.Log.Debug("fetch failed", "target", target.Host, "err", err)
		http.Error(w, "Upstream fetch failed: "+err.Error(), status)
		ev.Outcome, ev.OutcomeReason = "failed", reason
		ev.ConnectMS = dialer.connectMS.Load()
		ev.DurationMS = time.Since(start).Milliseconds()
		f.logEvent(ctx, ev)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	stripHopByHopHeaders(resp.Header)
	resp.Header.Del("Content-Length")
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", fmt.Sprint(resp.ContentLength))
	}
	w.Header().Set("X-Proxywi-Final-Url", resp.Request.URL.String())
	w.Header().Set("X-Proxywi-Agent", agent.Name)
	w.WriteHeader(resp.StatusCode)

	n, copyErr := io.Copy(w, resp.Body)
	ev.Outcome = "ok"
	if copyErr != nil {
		ev.Outcome, ev.OutcomeReason = "failed", "write"
	}
	ev.BytesIn = n
	ev.BytesOut = max(r.ContentLength, 0)
	ev.ConnectMS = dialer.connectMS.Load()
	ev.DurationMS = time.Since(start).Milliseconds()
	f.logEvent(ctx, ev)
}

func (f *FetchHandler) logEvent(ctx context.Context, ev storage.ProxyEvent) {
	ev.Protocol = "fetch"
	proxyEventSink{Store: f.Store, Log: f.Log, Hub: f.Hub}.record(ctx, ev)
}

func fetchRequestHeaders(in http.Header) http.Header {
	h := in.Clone()
	stripHopByHopHeaders(h)
	for _, name := range fetchDropRequestHeaders {
		h.Del(name)
	}
	for name := range h {
		for _, p := range fetchDropRequestPrefixes {
			if strings.HasPrefix(http.CanonicalHeaderKey(name), p) {
				h.Del(name)
				break
			}
		}
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", defaultFetchUA)
	}
	if h.Get("Accept") == "" {
		h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	}
	if h.Get("Accept-Language") == "" {
		h.Set("Accept-Language", "en-US,en;q=0.9")
	}
	return h
}

func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

type blockedError struct{ host string }

func (e *blockedError) Error() string { return "blocked by content policy: " + e.host }

type agentDialer struct {
	agent     *Agent
	blocklist *Blocklist
	connectMS atomic.Int64
}

type agentRoundTripper struct {
	d *agentDialer
}

func newAgentTransport(d *agentDialer) http.RoundTripper {
	return &agentRoundTripper{d: d}
}

func (t *agentRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	start := time.Now()
	conn, err := t.d.dial(ctx, hostPort(req.URL))
	if err != nil {
		return nil, err
	}

	if req.URL.Scheme == "https" {
		uconn := utls.UClient(conn, &utls.Config{ServerName: req.URL.Hostname()}, utls.HelloChrome_Auto)
		if err := uconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		t.d.connectMS.CompareAndSwap(0, time.Since(start).Milliseconds())
		if uconn.ConnectionState().NegotiatedProtocol == "h2" {
			return roundTripH2(uconn, req)
		}
		return roundTripH1(uconn, req)
	}
	t.d.connectMS.CompareAndSwap(0, time.Since(start).Milliseconds())
	return roundTripH1(conn, req)
}

func roundTripH1(conn net.Conn, req *http.Request) (*http.Response, error) {
	req.Close = true
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read response: %w", err)
	}
	resp.Body = &closeWithBody{ReadCloser: resp.Body, closer: conn}
	return resp, nil
}

func roundTripH2(conn net.Conn, req *http.Request) (*http.Response, error) {
	cc, err := (&http2.Transport{}).NewClientConn(conn) //nolint:staticcheck // SA1019: see comment above
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("h2 setup: %w", err)
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	resp.Body = &closeWithBody{ReadCloser: resp.Body, closer: cc}
	return resp, nil
}

type closeWithBody struct {
	io.ReadCloser
	closer io.Closer
}

func (c *closeWithBody) Close() error {
	err := c.ReadCloser.Close()
	_ = c.closer.Close()
	return err
}

func (d *agentDialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if d.blocklist != nil && d.blocklist.IsBlocked(host) {
		return nil, &blockedError{host: host}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stream, err := d.agent.OpenProxyStream(dialCtx, addr)
	if err != nil {
		return nil, fmt.Errorf("dial via agent: %w", err)
	}
	br := bufio.NewReader(stream)
	var reply tunnel.ProxyReply
	if err := tunnel.ReadJSONLine(br, &reply); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("agent reply: %w", err)
	}
	if !reply.OK {
		_ = stream.Close()
		return nil, fmt.Errorf("agent: %s", reply.Error)
	}
	_ = stream.SetDeadline(time.Time{})
	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}
	return &bufferedConn{Conn: stream, r: br}, nil
}

// bufferedConn keeps bytes the agent-reply reader already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
