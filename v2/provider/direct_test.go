package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-pkgz/auth/v2/logger"
	"github.com/go-pkgz/auth/v2/token"
)

func TestDirect_LoginHandler(t *testing.T) {
	testCases := map[string]struct {
		makeRequest func(t *testing.T) *http.Request
	}{
		"GET": {
			makeRequest: func(t *testing.T) *http.Request {
				req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123&from=http://example.com", http.NoBody)
				require.NoError(t, err)
				return req
			},
		},
		"POST application/x-www-form-urlencoded": {
			makeRequest: func(t *testing.T) *http.Request {
				form := url.Values{
					"user":   {"myuser"},
					"passwd": {"pppp"},
					"aud":    {"xyz123"},
				}
				req, err := http.NewRequest("POST", "/login?from=http://example.com", strings.NewReader(form.Encode()))
				require.NoError(t, err)
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
		},
		"POST application/json": {
			makeRequest: func(t *testing.T) *http.Request {
				jsonBody := `{"user":"myuser", "passwd":"pppp", "aud":"xyz123"}`
				req, err := http.NewRequest("POST", "/login?from=http://example.com", strings.NewReader(jsonBody))
				require.NoError(t, err)
				req.Header.Add("Content-Type", "application/json")
				return req
			},
		},
		"POST application/json; charset=utf-8": {
			makeRequest: func(t *testing.T) *http.Request {
				jsonBody := `{"user":"myuser", "passwd":"pppp", "aud":"xyz123"}`
				req, err := http.NewRequest("POST", "/login?from=http://example.com", strings.NewReader(jsonBody))
				require.NoError(t, err)
				req.Header.Add("Content-Type", "application/json; charset=utf-8")
				return req
			},
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			d := DirectHandler{
				ProviderName: "test",
				CredChecker:  &mockCredsChecker{ok: true},
				TokenService: token.NewService(token.Opts{
					SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
					TokenDuration:  time.Hour,
					CookieDuration: time.Hour * 24 * 31,
				}),
				Issuer: "iss-test",
				L:      logger.Std,
			}

			assert.Equal(t, "test", d.Name())
			handler := http.HandlerFunc(d.LoginHandler)

			rr := httptest.NewRecorder()
			req := test.makeRequest(t)
			handler.ServeHTTP(rr, req)
			assert.Equal(t, 200, rr.Code)
			assert.Equal(t, `{"name":"myuser","id":"test_ed6307123e30cc7682328522d1d090d9c7525b32","picture":""}`+"\n", rr.Body.String())

			request := &http.Request{Header: http.Header{"Cookie": rr.Header()["Set-Cookie"]}}
			c, err := request.Cookie("JWT")
			require.NoError(t, err)
			claims, err := d.TokenService.Parse(c.Value)
			require.NoError(t, err)
			t.Logf("%+v", claims)
			assert.Equal(t, "xyz123", claims.Audience[0])
			assert.Equal(t, "iss-test", claims.Issuer)
			assert.True(t, claims.ExpiresAt.After(time.Now()))
			assert.Equal(t, "myuser", claims.User.Name)
		})
	}
}

func TestDirect_LoginHandlerCustomUserID(t *testing.T) {
	d := DirectHandler{
		ProviderName: "test",
		CredChecker:  &mockCredsChecker{ok: true},
		TokenService: token.NewService(token.Opts{
			SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
			TokenDuration:  time.Hour,
			CookieDuration: time.Hour * 24 * 31,
		}),
		Issuer: "iss-test",
		L:      logger.Std,
		UserIDFunc: func(user string, r *http.Request) string {
			return user + "_custom_id"
		},
	}

	assert.Equal(t, "test", d.Name())
	handler := http.HandlerFunc(d.LoginHandler)
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123&from=http://example.com", http.NoBody)
	require.NoError(t, err)
	handler.ServeHTTP(rr, req)
	assert.Equal(t, 200, rr.Code)
	assert.Equal(t, `{"name":"myuser","id":"test_18c4eec1ecbe23902609e999c4d3da997e7ac10f","picture":""}`+"\n", rr.Body.String())
}

// regression: a 40-hex username skipped hashing and got the id of the user whose sha1 it spells.
func TestDirect_LoginHandlerHexUserID(t *testing.T) {
	const aliceHash = "522b276a356bdf39013dfabea2cd43e141ecc9e8"
	tbl := []struct {
		name   string
		idFunc UserIDFunc
		wantID string
	}{
		{name: "hex username is hashed", wantID: "test_c7ce375e45f37b15ba20069e4c26e87af25a6523"},
		{name: "custom id func keeps hex passthrough", idFunc: func(string, *http.Request) string { return aliceHash }, wantID: "test_" + aliceHash},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			d := DirectHandler{
				ProviderName: "test",
				CredChecker:  &mockCredsChecker{ok: true},
				TokenService: token.NewService(token.Opts{
					SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
					TokenDuration:  time.Hour,
					CookieDuration: time.Hour,
				}),
				Issuer:     "iss-test",
				L:          logger.NoOp,
				UserIDFunc: tt.idFunc,
			}
			rr := httptest.NewRecorder()
			req, err := http.NewRequest("GET", "/login?user="+aliceHash+"&passwd=pppp", http.NoBody)
			require.NoError(t, err)
			d.LoginHandler(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, `{"name":"`+aliceHash+`","id":"`+tt.wantID+`","picture":""}`+"\n", rr.Body.String())
		})
	}
}

// TestDirect_LoginHandlerSessionOnly proves the documented session parameter, and the
// legacy sess spelling, both produce a session cookie instead of a persistent one.
func TestDirect_LoginHandlerSessionOnly(t *testing.T) {
	tbl := []struct {
		name       string
		query      string
		wantMaxAge int
	}{
		{"persistent by default", "", 24 * 31 * 3600},
		{"documented session param", "&session=1", 0},
		{"legacy sess param", "&sess=1", 0},
		{"session explicitly off", "&session=0", 24 * 31 * 3600},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			d := DirectHandler{
				ProviderName: "test",
				CredChecker:  &mockCredsChecker{ok: true},
				TokenService: token.NewService(token.Opts{
					SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
					TokenDuration:  time.Hour,
					CookieDuration: time.Hour * 24 * 31,
				}),
				Issuer: "iss-test",
				L:      logger.Std,
			}

			rr := httptest.NewRecorder()
			req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123"+tt.query, http.NoBody)
			require.NoError(t, err)
			http.HandlerFunc(d.LoginHandler).ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)

			var jwtCookie *http.Cookie
			for _, c := range rr.Result().Cookies() {
				if c.Name == "JWT" {
					jwtCookie = c
				}
			}
			require.NotNil(t, jwtCookie, "JWT cookie set")
			assert.Equal(t, tt.wantMaxAge, jwtCookie.MaxAge)
		})
	}
}

func TestDirect_LoginHandlerFailed(t *testing.T) {
	testCases := map[string]struct {
		makeRequest func(t *testing.T) *http.Request
		credChecker CredChecker
		wantCode    int
		wantBody    string
	}{
		"no credential checker": {
			makeRequest: func(t *testing.T) *http.Request {
				req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123", http.NoBody)
				require.NoError(t, err)
				return req
			},
			credChecker: nil,
			wantCode:    http.StatusInternalServerError,
			wantBody:    `{"error":"no credential checker"}`,
		},
		"failed to check user credentials": {
			makeRequest: func(t *testing.T) *http.Request {
				req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123", http.NoBody)
				require.NoError(t, err)
				return req
			},
			credChecker: &mockCredsChecker{err: fmt.Errorf("some err"), ok: false},
			wantCode:    http.StatusInternalServerError,
			wantBody:    `{"error":"failed to check user credentials"}`,
		},
		"incorrect user or password": {
			makeRequest: func(t *testing.T) *http.Request {
				req, err := http.NewRequest("GET", "/login?user=myuser&passwd=pppp&aud=xyz123", http.NoBody)
				require.NoError(t, err)
				return req
			},
			credChecker: &mockCredsChecker{err: nil, ok: false},
			wantCode:    http.StatusForbidden,
			wantBody:    `{"error":"incorrect user or password"}`,
		},
		"malformed json body": {
			makeRequest: func(t *testing.T) *http.Request {
				jsonBody := `{"user":"myuser"`
				req, err := http.NewRequest("POST", "/login?from=http://example.com", strings.NewReader(jsonBody))
				require.NoError(t, err)
				req.Header.Add("Content-Type", "application/json")
				return req
			},
			credChecker: &mockCredsChecker{err: nil, ok: true},
			wantCode:    http.StatusBadRequest,
			wantBody:    `{"error":"failed to parse credentials"}`,
		},
		"malformed application/x-www-form-urlencoded body": {
			makeRequest: func(t *testing.T) *http.Request {
				req, err := http.NewRequest("POST", "/login?from=http://example.com", nil) //nolint
				require.NoError(t, err)
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			credChecker: &mockCredsChecker{err: nil, ok: true},
			wantCode:    http.StatusBadRequest,
			wantBody:    `{"error":"failed to parse credentials"}`,
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			d := DirectHandler{
				ProviderName: "test",
				CredChecker:  test.credChecker,
				TokenService: token.NewService(token.Opts{
					SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
					TokenDuration:  time.Hour,
					CookieDuration: time.Hour * 24 * 31,
				}),
				Issuer: "iss-test",
				L:      logger.Std,
			}

			handler := http.HandlerFunc(d.LoginHandler)
			rr := httptest.NewRecorder()
			req := test.makeRequest(t)
			handler.ServeHTTP(rr, req)
			assert.Equal(t, test.wantCode, rr.Code)
			assert.Equal(t, test.wantBody+"\n", rr.Body.String())
		})
	}
}

func TestDirect_LoginHandlerKeepsPasswordOutOfLogs(t *testing.T) {
	const form, jsonBody = "application/x-www-form-urlencoded", "application/json"
	const badLogin, badForm = "incorrect user or password - ", "failed to parse request: "
	const badJSON = "failed to parse request body: "
	tests := []struct {
		name, method, query, contentType, body string
		status                                 int
		log                                    string
	}{
		{name: "query", method: "GET", query: "user=myuser&passwd=secret-password&aud=xyz123", status: http.StatusForbidden, log: badLogin},
		{name: "query with a wrong escape in the password", method: "GET", query: "user=myuser&passwd=100%secret-password&aud=xyz123",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with a semicolon", method: "GET", query: "aud=xyz123&user=myuser;passwd=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with an ampersand in the password", method: "GET", query: "user=myuser&passwd=100&secret-password&aud=xyz123",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with another parameter in the password", method: "GET", query: "user=myuser&passwd=100&user=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with an escaped equals sign", method: "GET", query: "user=myuser&passwd%3Dsecret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with an escaped ampersand", method: "GET", query: "user=myuser%26passwd=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "query with a second question mark", method: "GET", query: "user=myuser?passwd=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "user with passwd in the name", method: "GET", query: "user=passwd-admin&passwd=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "escaped name of the parameter", method: "GET", query: "user=myuser&p%61sswd=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "wrong name of the parameter", method: "GET", query: "user=myuser&password=secret-password",
			status: http.StatusForbidden, log: badLogin},
		{name: "one valid password of two", method: "GET", query: "passwd=1&passwd=100%secret-password", status: http.StatusForbidden,
			log: badLogin},
		{name: "query of a form", method: "POST", query: "session=1&passwd=100%secret-password", contentType: form, body: "user=myuser",
			status: http.StatusBadRequest, log: badForm + "invalid URL escape - "},
		{name: "form with a wrong escape", method: "POST", query: "session=1", contentType: form,
			body: "user=myuser&passwd=100%secret-password", status: http.StatusBadRequest, log: badForm + "invalid URL escape - "},
		{name: "form with a semicolon", method: "POST", query: "session=1", contentType: form,
			body: "user=myuser;passwd=secret-password", status: http.StatusBadRequest, log: badForm + "invalid semicolon separator in query"},
		{name: "json with a wrong escape", method: "POST", query: "session=1", contentType: jsonBody,
			body: `{"user":"myuser","passwd":"100\u1secret"}`, status: http.StatusBadRequest, log: badJSON + "invalid JSON at offset "},
		{name: "json with a number", method: "POST", query: "session=1", contentType: jsonBody,
			body: `{"user":"myuser","passwd":97531864}`, status: http.StatusBadRequest, log: badJSON + "json: cannot unmarshal number"},
		{name: "json that is cut", method: "POST", query: "session=1", contentType: jsonBody,
			body: `{"user":"myuser","passwd":"secret-pass`, status: http.StatusBadRequest, log: badJSON + "unexpected EOF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logBuf := strings.Builder{}
			d := DirectHandler{
				ProviderName: "test",
				CredChecker:  &mockCredsChecker{ok: false},
				L:            logger.Func(func(format string, args ...any) { fmt.Fprintf(&logBuf, format, args...) }),
			}
			req := httptest.NewRequest(tt.method, "/login?"+tt.query, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			rr := httptest.NewRecorder()
			d.LoginHandler(rr, req)

			assert.Equal(t, tt.status, rr.Code)
			assert.Equal(t, tt.query, req.URL.RawQuery, "original request must not be mutated")
			for _, part := range []string{"secret", "%se", "u1se", "9753"} {
				assert.NotContains(t, logBuf.String(), part, "a part of the password")
			}
			assert.Contains(t, logBuf.String(), tt.log)
			assert.Contains(t, logBuf.String(), " - /login [caused by ", "the address has no query")
		})
	}
}

func TestDirect_Logout(t *testing.T) {
	d := DirectHandler{
		ProviderName: "test",
		CredChecker:  &mockCredsChecker{ok: true},
		TokenService: token.NewService(token.Opts{
			SecretReader:   token.SecretFunc(func(string) (string, error) { return "secret", nil }),
			TokenDuration:  time.Hour,
			CookieDuration: time.Hour * 24 * 31,
		}),
		Issuer: "iss-test",
		L:      logger.Std,
	}

	handler := http.HandlerFunc(d.LogoutHandler)
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/logout", http.NoBody)
	require.NoError(t, err)
	handler.ServeHTTP(rr, req)
	assert.Equal(t, 200, rr.Code)
	assert.Equal(t, 2, len(rr.Header()["Set-Cookie"]))

	request := &http.Request{Header: http.Header{"Cookie": rr.Header()["Set-Cookie"]}}
	c, err := request.Cookie("JWT")
	require.NoError(t, err)
	assert.Equal(t, time.Time{}, c.Expires)

	c, err = request.Cookie("XSRF-TOKEN")
	require.NoError(t, err)
	assert.Equal(t, time.Time{}, c.Expires)
}

func TestDirect_AuthHandler(t *testing.T) {
	d := DirectHandler{}
	handler := http.HandlerFunc(d.AuthHandler)
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/callback", http.NoBody)
	require.NoError(t, err)
	handler.ServeHTTP(rr, req)
	assert.Equal(t, 200, rr.Code)
}

func TestDirect_CredChecker(t *testing.T) {
	ch := CredCheckerFunc(func(user string, password string) (ok bool, err error) {
		if user == "dev" && password == "password" {
			return true, nil
		}
		return false, nil
	})

	ok, err := ch.Check("user", "blah")
	assert.NoError(t, err)
	assert.False(t, ok)

	ok, err = ch.Check("dev", "password")
	assert.NoError(t, err)
	assert.True(t, ok)
}

type mockCredsChecker struct {
	ok  bool
	err error
}

func (m *mockCredsChecker) Check(string, string) (ok bool, err error) { return m.ok, m.err }
