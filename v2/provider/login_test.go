package provider

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dghubble/oauth1"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/go-pkgz/auth/v2/logger"
	"github.com/go-pkgz/auth/v2/token"
)

func TestAudienceFromRequest(t *testing.T) {
	tbl := []struct{ name, query, want string }{
		{"site", "site=s1", "s1"},
		{"aud", "aud=a1", "a1"},
		{"site is read first", "site=s1&aud=a1", "s1"},
		{"empty site", "site=&aud=a1", "a1"},
		{"neither", "from=http://example.com", ""},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, audienceFromRequest(httptest.NewRequest(http.MethodGet, "/login?"+tt.query, http.NoBody)))
		})
	}
}

// regression: a failed callback logged its whole query, with the oauth code and a token passed in it.
func TestCallbackErrorLogOmitsQuery(t *testing.T) {
	const oauth2Query = "state=st&code=secret-code&token=secret-token"
	const oauth1Query = "oauth_token=secret-token&oauth_verifier=secret-verifier"

	newOauth2 := func(_ *testing.T, p Params, serverURL string) Provider {
		return initOauth2Handler(p, Oauth2Handler{name: "mock", endpoint: oauth2.Endpoint{TokenURL: serverURL}})
	}
	newOauth1 := func(_ *testing.T, p Params, serverURL string) Provider {
		return initOauth1Handler(p, Oauth1Handler{name: "mock",
			conf: oauth1.Config{Endpoint: oauth1.Endpoint{AccessTokenURL: serverURL}}})
	}
	newApple := func(t *testing.T, p Params, serverURL string) Provider {
		ah, err := prepareAppleHandlerTest("", []string{})
		require.NoError(t, err)
		ah.Params, ah.name, ah.endpoint = p, "mock", oauth2.Endpoint{TokenURL: serverURL}
		return ah
	}

	tbl := []struct {
		name        string
		newProvider func(t *testing.T, p Params, serverURL string) Provider
		query       string
		noCookie    bool
		answer      string // of the token endpoint, 400 when empty
		status      int
		msg         string
	}{
		{name: "oauth2 no cookie", newProvider: newOauth2, query: oauth2Query, noCookie: true, status: 500, msg: "failed to get token"},
		{name: "oauth2 other state", newProvider: newOauth2, query: "x" + oauth2Query, status: 403, msg: "unexpected state"},
		{name: "oauth2 exchange", newProvider: newOauth2, query: oauth2Query, status: 500, msg: "exchange failed"},
		{name: "oauth1 no cookie", newProvider: newOauth1, query: oauth1Query, noCookie: true, status: 500, msg: "failed to get token"},
		{name: "oauth1 no verifier", newProvider: newOauth1, query: "oauth_token=secret-token", status: 500,
			msg: "failed to parse response from oauth1 server"},
		{name: "oauth1 access token", newProvider: newOauth1, query: oauth1Query, status: 500,
			msg: "failed to get accessToken and accessSecret"},
		{name: "apple bad query", newProvider: newApple, query: oauth2Query + "&bad=%zz", status: 500,
			msg: "read callback response from data failed"},
		{name: "apple no cookie", newProvider: newApple, query: oauth2Query, noCookie: true, status: 500, msg: "failed to get token"},
		{name: "apple other state", newProvider: newApple, query: "x" + oauth2Query, status: 403, msg: "unexpected state"},
		{name: "apple exchange", newProvider: newApple, query: oauth2Query, status: 500, msg: "exchange failed"},
		{name: "apple bad id_token", newProvider: newApple, query: oauth2Query, answer: `{"id_token":"bad"}`, status: 500,
			msg: "failed to token validation, key is invalid: "},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.answer == "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(tt.answer))
			}))
			defer ts.Close()

			var logged strings.Builder
			svc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), TokenDuration: time.Hour})
			p := tt.newProvider(t, Params{URL: "http://example.com", Cid: "cid", Csecret: "csecret", JwtService: svc,
				L: logger.Func(func(format string, args ...any) { fmt.Fprintf(&logged, format+"\n", args...) })}, ts.URL)

			r := httptest.NewRequest(http.MethodGet, "/auth/mock/callback?"+tt.query, http.NoBody)
			if !tt.noCookie {
				handshake, err := svc.Token(token.Claims{Handshake: &token.Handshake{State: "st"},
					AuthProvider:     &token.AuthProvider{Name: "mock"},
					RegisteredClaims: jwt.RegisteredClaims{ID: "cid", Audience: []string{"remark42"}}})
				require.NoError(t, err)
				r.AddCookie(&http.Cookie{Name: "JWT", Value: handshake})
			}
			rr := httptest.NewRecorder()
			p.AuthHandler(rr, r)

			assert.Equal(t, tt.status, rr.Code)
			assert.JSONEq(t, `{"error":"`+tt.msg+`"}`, rr.Body.String())
			assert.Contains(t, logged.String(), tt.msg)
			assert.Contains(t, logged.String(), "/auth/mock/callback", "the path is still logged")
			assert.NotContains(t, logged.String(), "secret-")
		})
	}
}

// regression: the steps after the code exchange logged the query of the callback too.
func TestLoginStepErrorLogOmitsQuery(t *testing.T) {
	loadUser := func(infoURL string) func(p Params, w http.ResponseWriter, r *http.Request) bool {
		return func(p Params, w http.ResponseWriter, r *http.Request) bool {
			_, ok := p.loadUser(w, r, http.DefaultClient, infoURL, func(UserData, []byte) token.User { return token.User{} })
			return ok
		}
	}
	info := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		case "/short":
			w.Header().Set("Content-Length", "10")
		case "/html":
			_, _ = w.Write([]byte("<html>"))
		default:
			_, _ = w.Write([]byte("{}"))
		}
	}))
	defer info.Close()

	tbl := []struct {
		name   string
		step   func(p Params, w http.ResponseWriter, r *http.Request) bool
		status int
		msg    string
	}{
		{name: "bad info url", step: loadUser("http://bad host"), status: 500, msg: "failed to make user info request"},
		{name: "info unreachable", step: loadUser("unknown://example.com"), status: 503, msg: "failed to get client info"},
		{name: "info denied", step: loadUser(info.URL + "/denied"), status: 503, msg: "failed to get user info"},
		{name: "info cut short", step: loadUser(info.URL + "/short"), status: 500, msg: "failed to read user info"},
		{name: "info not json", step: loadUser(info.URL + "/html"), status: 500, msg: "failed to unmarshal user info"},
		{name: "no user id", step: loadUser(info.URL), status: 503, msg: "failed to get user info"},
		{name: "avatar", step: func(p Params, w http.ResponseWriter, r *http.Request) bool {
			return p.saveAvatar(w, r, &token.User{}, false, http.DefaultClient)
		}, status: 500, msg: "failed to save avatar to proxy"},
		{name: "session", step: func(p Params, w http.ResponseWriter, r *http.Request) bool {
			return p.startSession(w, r, "mock", &token.User{}, token.Claims{})
		}, status: 500, msg: "failed to set token"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var logged strings.Builder
			p := Params{
				L:           logger.Func(func(format string, args ...any) { fmt.Fprintf(&logged, format+"\n", args...) }),
				AvatarSaver: mockAvatarSaverVerif{err: errors.New("no space")},
				JwtService: token.NewService(token.Opts{
					SecretReader: token.SecretFunc(func(string) (string, error) { return "", errors.New("no secret") })}),
			}
			rr := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/auth/mock/callback?code=secret-code&token=secret-token", http.NoBody)

			assert.False(t, tt.step(p, rr, r))
			assert.Equal(t, tt.status, rr.Code)
			assert.JSONEq(t, `{"error":"`+tt.msg+`"}`, rr.Body.String())
			assert.Contains(t, logged.String(), tt.msg)
			assert.Contains(t, logged.String(), "/auth/mock/callback", "the path is still logged")
			assert.NotContains(t, logged.String(), "secret-")
		})
	}
}
