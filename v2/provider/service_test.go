package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-pkgz/auth/v2/avatar"
	"github.com/go-pkgz/auth/v2/logger"
	"github.com/go-pkgz/auth/v2/token"
)

func TestSessionOnlyFromRequest(t *testing.T) {
	tbl := []struct {
		name  string
		query string
		want  bool
	}{
		{"no params", "", false},
		{"documented session=1", "?session=1", true},
		{"documented session=0", "?session=0", false},
		{"legacy sess=1", "?sess=1", true},
		{"legacy sess=0", "?sess=0", false},
		{"session wins over sess", "?session=1&sess=0", true},
		{"sess used when session empty", "?session=&sess=1", true},
		{"unrelated param", "?other=1", false},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "/login"+tt.query, http.NoBody)
			require.NoError(t, err)
			assert.Equal(t, tt.want, sessionOnlyFromRequest(req))
		})
	}
}

func TestHandler(t *testing.T) {

	tbl := []struct {
		method string
		url    string
		code   int
		resp   string
	}{
		{"GET", "/login", 200, "login"},
		{"POST", "/login", 200, "login"},
		{"GET", "/callback", 200, "callback"},
		{"GET", "/logout", 200, "logout"},
		{"GET", "/blah", 404, ""},
		{"PUT", "/login", 405, ""},
	}
	svc := NewService(&mockHandler{})
	handler := http.HandlerFunc(svc.Handler)

	for n, tt := range tbl {
		t.Run(fmt.Sprintf("check-%d", n), func(t *testing.T) {
			rr := httptest.NewRecorder()
			req, err := http.NewRequest(tt.method, tt.url, http.NoBody)
			require.NoError(t, err)
			handler.ServeHTTP(rr, req)
			assert.Equal(t, tt.code, rr.Code)
			assert.Equal(t, tt.resp, rr.Body.String())
		})
	}

}

func TestHandshakeFromCookie(t *testing.T) {
	svc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), TokenDuration: time.Hour})
	mint := func(t *testing.T, exp *jwt.NumericDate) string {
		t.Helper()
		tkn, err := svc.Token(token.Claims{Handshake: &token.Handshake{State: "st"},
			RegisteredClaims: jwt.RegisteredClaims{ID: "cid", Audience: []string{"remark42"}, ExpiresAt: exp}})
		require.NoError(t, err)
		return tkn
	}

	tbl := []struct {
		name    string
		cookie  bool
		exp     *jwt.NumericDate
		wantErr string
	}{
		{name: "valid cookie", cookie: true, exp: jwt.NewNumericDate(time.Now().Add(30 * time.Minute))},
		{name: "expired cookie", cookie: true, exp: jwt.NewNumericDate(time.Now().Add(-time.Minute)), wantErr: "handshake token expired"},
		{name: "cookie without exp", cookie: true, exp: nil},
		{name: "cookie with zero exp", cookie: true, exp: jwt.NewNumericDate(time.Unix(0, 0))},
		{name: "query only", cookie: false, exp: jwt.NewNumericDate(time.Now().Add(30 * time.Minute)), wantErr: "token cookie was not presented"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			tkn := mint(t, tt.exp)
			r := httptest.NewRequest(http.MethodGet, "/callback?state=st&token="+tkn, http.NoBody)
			if tt.cookie {
				r.AddCookie(&http.Cookie{Name: "JWT", Value: tkn})
			}
			claims, err := handshakeFromCookie(svc, r, "mock")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, claims.Handshake)
			assert.Equal(t, "st", claims.Handshake.State)
			assert.Equal(t, "state=st&token="+tkn, r.URL.RawQuery, "original request must stay untouched")
		})
	}
}

func TestHandshakeFromCookieWithSeveralCookies(t *testing.T) {
	newService := func(disableXSRF bool) *token.Service {
		return token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), DisableXSRF: disableXSRF})
	}
	mint := func(claims token.Claims) string {
		tkn, err := newService(false).Token(claims)
		require.NoError(t, err)
		return tkn
	}
	handshake := func(provider, state string, exp time.Duration) string {
		return mint(token.Claims{Handshake: &token.Handshake{State: state}, AuthProvider: &token.AuthProvider{Name: provider},
			RegisteredClaims: jwt.RegisteredClaims{ID: "cid", Audience: []string{"remark42"}, ExpiresAt: jwt.NewNumericDate(time.Now().Add(exp))}})
	}
	session := func(exp time.Duration) string {
		return mint(token.Claims{User: &token.User{ID: "mock_1", Name: "user"},
			RegisteredClaims: jwt.RegisteredClaims{ID: "session", Audience: []string{"remark42"}, ExpiresAt: jwt.NewNumericDate(time.Now().Add(exp))}})
	}
	own := handshake("mock", "own", time.Minute)
	junk := make([]string, maxHandshakeCookies-1)
	for i := range junk {
		junk[i] = fmt.Sprintf("junk%d", i)
	}

	tbl := []struct {
		name        string
		cookies     []string
		disableXSRF bool
		custom      bool
		found       bool
		wantErr     string
	}{
		{name: "after a session", cookies: []string{session(time.Hour), own}, found: true},
		{name: "after a session, xsrf disabled", cookies: []string{session(time.Hour), own}, disableXSRF: true, found: true},
		{name: "after an expired session", cookies: []string{session(-time.Hour), own}, found: true},
		{name: "before a session", cookies: []string{own, session(time.Hour)}, found: true},
		{name: "after a handshake of another provider", cookies: []string{handshake("other", "other", time.Minute), own}, found: true},
		{name: "after an expired own handshake", cookies: []string{handshake("mock", "old", -time.Minute), own}, found: true},
		{name: "last cookie within the cap", cookies: append(append([]string{session(time.Hour)}, junk[1:]...), own),
			found: true},
		{name: "past the cap", cookies: append(append([]string{session(time.Hour)}, junk...), own), wantErr: "xsrf mismatch"},
		{name: "custom token service", cookies: []string{session(time.Hour), own}, custom: true, wantErr: "xsrf mismatch"},
		{name: "only a session", cookies: []string{session(time.Hour), session(time.Hour)}, wantErr: "xsrf mismatch"},
		{name: "expired own handshake after a session", cookies: []string{session(time.Hour), handshake("mock", "old", -time.Minute)},
			wantErr: "xsrf mismatch"},
		{name: "only another provider", cookies: []string{handshake("other", "other", time.Minute), session(time.Hour)}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/callback?state=own", http.NoBody)
			for _, v := range tt.cookies {
				r.AddCookie(&http.Cookie{Name: "JWT", Value: v})
			}
			var svc TokenService = newService(tt.disableXSRF)
			if tt.custom {
				svc = struct{ TokenService }{svc}
			}
			claims, err := handshakeFromCookie(svc, r, "mock")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.found, isHandshakeFor(claims, "mock"))
			if tt.found {
				assert.Equal(t, "own", claims.Handshake.State)
			}
		})
	}
}

func TestIsHandshakeFor(t *testing.T) {
	hs := &token.Handshake{State: "st"}
	tbl := []struct {
		name     string
		claims   token.Claims
		provider string
		want     bool
	}{
		{"own handshake", token.Claims{Handshake: hs, AuthProvider: &token.AuthProvider{Name: "github"}}, "github", true},
		{"other provider", token.Claims{Handshake: hs, AuthProvider: &token.AuthProvider{Name: "google"}}, "github", false},
		{"no provider", token.Claims{Handshake: hs}, "github", false},
		{"empty provider name", token.Claims{Handshake: hs, AuthProvider: &token.AuthProvider{}}, "github", false},
		{"both names empty", token.Claims{Handshake: hs, AuthProvider: &token.AuthProvider{}}, "", false},
		{"no handshake", token.Claims{AuthProvider: &token.AuthProvider{Name: "github"}}, "github", false},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isHandshakeFor(tt.claims, tt.provider))
		})
	}
}

func checkCallbackRejectsForeignHandshake(t *testing.T, query string,
	newProvider func(t *testing.T, p Params, serverURL string) Provider) {
	t.Helper()
	svc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), TokenDuration: time.Hour})
	session, err := svc.Token(token.Claims{User: &token.User{ID: "mock_1", Name: "user"},
		RegisteredClaims: jwt.RegisteredClaims{ID: "session", Audience: []string{"remark42"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}})
	require.NoError(t, err)
	tbl := []struct {
		name     string
		provider *token.AuthProvider
		session  string
		accepted bool
	}{
		{name: "own handshake", provider: &token.AuthProvider{Name: "mock"}, accepted: true},
		{name: "own handshake after a session cookie", provider: &token.AuthProvider{Name: "mock"}, session: session, accepted: true},
		{name: "other provider", provider: &token.AuthProvider{Name: "other"}},
		{name: "no provider", provider: nil},
		{name: "empty provider name", provider: &token.AuthProvider{}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer ts.Close()

			var logged strings.Builder
			l := logger.Func(func(format string, args ...any) { fmt.Fprintf(&logged, format+"\n", args...) })
			p := newProvider(t, Params{URL: "http://example.com", Cid: "cid", Csecret: "csecret", JwtService: svc, L: l}, ts.URL)
			require.Equal(t, "mock", p.Name())

			handshake, err := svc.Token(token.Claims{Handshake: &token.Handshake{State: "st"}, AuthProvider: tt.provider,
				RegisteredClaims: jwt.RegisteredClaims{ID: "cid", Audience: []string{"remark42"}}})
			require.NoError(t, err)
			r := httptest.NewRequest(http.MethodGet, "/auth/mock/callback?"+query, http.NoBody)
			if tt.session != "" {
				r.AddCookie(&http.Cookie{Name: "JWT", Value: tt.session})
			}
			r.AddCookie(&http.Cookie{Name: "JWT", Value: handshake})
			rr := httptest.NewRecorder()
			p.AuthHandler(rr, r)

			assert.Empty(t, rr.Result().Cookies())
			if tt.accepted {
				assert.NotZero(t, calls.Load(), "own handshake must get to the code exchange")
				return
			}
			assert.Equal(t, http.StatusForbidden, rr.Code)
			assert.Contains(t, rr.Body.String(), "invalid handshake token")
			assert.Zero(t, calls.Load(), "no code exchange for a foreign handshake")
			assert.Contains(t, logged.String(), "invalid handshake token")
			assert.NotContains(t, logged.String(), "unused-code")
		})
	}
}

func TestRandToken(t *testing.T) {
	s1, err := randToken()
	assert.NoError(t, err)
	assert.NotEqual(t, "", s1)
	t.Log(s1)

	s2, err := randToken()
	assert.NoError(t, err)
	assert.NotEqual(t, "", s2)
	assert.NotEqual(t, s2, s1)
	t.Log(s2)
}

func TestLocalBindAddr(t *testing.T) {
	tests := []struct {
		name string
		host string
		port string
		want string
	}{
		{name: "empty host defaults to 127.0.0.1 (the security-relevant default)", host: "", port: "8080", want: "127.0.0.1:8080"},
		{name: "explicit 127.0.0.1 honored", host: "127.0.0.1", port: "8080", want: "127.0.0.1:8080"},
		{name: "explicit non-loopback honored (opt-in to LAN exposure)", host: "192.168.1.10", port: "8080", want: "192.168.1.10:8080"},
		{name: "explicit 0.0.0.0 honored (caller is asking for it)", host: "0.0.0.0", port: "8080", want: "0.0.0.0:8080"},
		{name: "ipv6 hostname is bracketed by net.JoinHostPort", host: "::1", port: "8080", want: "[::1]:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, localBindAddr(tt.host, tt.port))
		})
	}
}

func TestLocalBindAddr_DefaultIsNotAllInterfaces(t *testing.T) {
	addr := localBindAddr("", "12345")
	assert.NotEqual(t, ":12345", addr, "default bind must not be all-interfaces")
	assert.False(t, strings.HasPrefix(addr, ":"), "default bind must include a hostname, not the bare-port shorthand")
}

func TestLogSummaries(t *testing.T) {
	assert.Equal(t, "keys=[email id name picture]", userDataLogSummary(UserData{
		"id":      "123",
		"name":    "Jane User",
		"email":   "secret@example.com",
		"picture": "https://example.com/pic.png",
	}))

	summary := userLogSummary(token.User{
		ID:      "provider_user123",
		Name:    "Jane User",
		Picture: "https://example.com/pic.png?token=secret",
		Email:   "secret@example.com",
		Attributes: map[string]any{
			"tier":  "gold",
			"admin": true,
		},
		Role:     "admin",
		Audience: "site1",
	})

	assert.Contains(t, summary, `id="provider_user123"`)
	assert.Contains(t, summary, `name="Jane User"`)
	assert.Contains(t, summary, "picture=true")
	assert.Contains(t, summary, "email=true")
	assert.Contains(t, summary, "attrs=[admin tier]")
	assert.Contains(t, summary, "role=true")
	assert.Contains(t, summary, "audience=true")
	assert.NotContains(t, summary, "secret@example.com")
	assert.NotContains(t, summary, "gold")
	assert.NotContains(t, summary, "https://example.com")
}

// with a deadline on the request, the picture fetch gets half of the time left, and no more than the client allows
func TestSetAvatarBudget(t *testing.T) {
	var gotTimeout time.Duration
	saver := avatarSaverFunc(func(u token.User, client *http.Client) (string, error) {
		gotTimeout = client.Timeout
		return "http://example.com/" + u.ID, nil
	})
	client := &http.Client{Timeout: 5 * time.Second}

	_, err := setAvatar(context.Background(), saver, token.User{ID: "user1"}, client)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, gotTimeout, "no deadline, the client's own timeout")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = setAvatar(ctx, saver, token.User{ID: "user1"}, client)
	require.NoError(t, err)
	assert.Greater(t, gotTimeout, 500*time.Millisecond)
	assert.LessOrEqual(t, gotTimeout, time.Second, "half of the time left")
	assert.Equal(t, 5*time.Second, client.Timeout, "the caller's client is not changed")

	ctx, cancel = context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	_, err = setAvatar(ctx, saver, token.User{ID: "user1"}, client)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, gotTimeout, "never longer than the client allows")

	_, err = setAvatar(ctx, saver, token.User{ID: "user1"}, nil)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Minute, gotTimeout.Round(time.Minute), "a nil client gets the budget")
}

type avatarSaverFunc func(u token.User, client *http.Client) (string, error)

func (f avatarSaverFunc) Put(u token.User, client *http.Client) (string, error) { return f(u, client) }

func (f avatarSaverFunc) PutContent(string, io.Reader) (string, error) {
	return "", errors.New("not supported")
}

func TestSetAvatar(t *testing.T) {
	client := &http.Client{Timeout: time.Second}
	u, err := setAvatar(context.Background(), nil, token.User{Picture: "http://example.com/pic1.png"}, client)
	assert.NoError(t, err, "nil ava allowed")
	assert.Equal(t, token.User{Picture: "http://example.com/pic1.png"}, u)

	var nilProxy *avatar.Proxy
	var nilAva AvatarSaver = nilProxy
	u, err = setAvatar(context.Background(), nilAva, token.User{Picture: "http://example.com/pic1.png"}, client)
	assert.NoError(t, err, "nil ava allowed")
	assert.Equal(t, token.User{Picture: "http://example.com/pic1.png"}, u)

	u, err = setAvatar(context.Background(), mockAva{true, "http://example.com/pic1px.png"}, token.User{Picture: "http://example.com/pic1.png"}, client)
	assert.NoError(t, err)
	assert.Equal(t, token.User{Picture: "http://example.com/pic1px.png"}, u)

	_, err = setAvatar(context.Background(), mockAva{false, ""}, token.User{Picture: "http://example.com/pic1.png"}, client)
	assert.Error(t, err, "some error")
}

type mockAva struct {
	ok  bool
	res string
}

func (m mockAva) Put(token.User, *http.Client) (avatarURL string, err error) {
	if !m.ok {
		return "", fmt.Errorf("some error")
	}
	return m.res, nil
}

type mockHandler struct{}

func (n *mockHandler) Name() string { return "mock-handler" }
func (n *mockHandler) LoginHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("login"))
}
func (n *mockHandler) AuthHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("callback"))
}
func (n *mockHandler) LogoutHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("logout"))
}

// listenLocal takes a port the kernel picks and returns the base URL of the server startServer runs on it.
// Two servers that redirect to each other need both URLs before either has its handler.
func listenLocal(t *testing.T) (ln net.Listener, baseURL string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "can't bind test server")
	t.Cleanup(func() { _ = ln.Close() })
	return ln, "http://" + ln.Addr().String()
}

// startServer serves srv on ln until the end of the test
func startServer(t *testing.T, ln net.Listener, srv *http.Server) {
	t.Helper()
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()
}

// serveLocal serves h on a port the kernel picks and returns the server's base URL
func serveLocal(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, baseURL := listenLocal(t)
	startServer(t, ln, &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second})
	return baseURL
}

// freePort returns a port the kernel has just reported free, for servers that bind by number themselves
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "can't get a free port")
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

func TestLogoutErrorLogOmitsQuery(t *testing.T) {
	jwtService := token.NewService(token.Opts{
		SecretReader:    token.SecretFunc(func(string) (string, error) { return "secret", nil }),
		TokenDuration:   time.Hour,
		DisableJWTQuery: true,
	})
	tkn, err := jwtService.Token(token.Claims{User: &token.User{ID: "github_other", Name: "other"},
		RegisteredClaims: jwt.RegisteredClaims{Audience: []string{"site1"}, ID: "xsrf-other", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}})
	require.NoError(t, err)

	var logged strings.Builder
	params := Params{L: logger.Func(func(format string, args ...any) { fmt.Fprintf(&logged, format, args...) }),
		JwtService: jwtService}
	handlers := map[string]http.HandlerFunc{
		"oauth2": Oauth2Handler{Params: params}.LogoutHandler,
		"oauth1": Oauth1Handler{Params: params}.LogoutHandler,
		"apple":  AppleHandler{Params: params}.LogoutHandler,
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			logged.Reset()
			rr := httptest.NewRecorder()
			h(rr, httptest.NewRequest("GET", "/auth/"+name+"/logout?site=s1&token="+tkn, http.NoBody))
			assert.Equal(t, http.StatusForbidden, rr.Code)
			assert.Contains(t, logged.String(), "logout not allowed")
			assert.Contains(t, logged.String(), "/auth/"+name+"/logout", "the path is still logged")
			assert.NotContains(t, logged.String(), tkn, "the token in the query is not logged")
		})
	}
}
