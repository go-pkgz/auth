package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dghubble/oauth1"
	"github.com/golang-jwt/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-pkgz/auth/logger"
	"github.com/go-pkgz/auth/token"
)

const (
	timeout   = 100
	loginPort = 8983
	authPort  = 8984
)

func TestOauth1Login(t *testing.T) {
	teardown := prepOauth1Test(t, loginPort, authPort)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.Nil(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}

	// check non-admin, permanent
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login?site=remark", loginPort))
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)
	t.Logf("resp %s", string(body))
	t.Logf("headers: %+v", resp.Header)

	assert.Equal(t, 2, len(resp.Cookies()))
	assert.Equal(t, "JWT", resp.Cookies()[0].Name)
	assert.NotEqual(t, "", resp.Cookies()[0].Value, "token set")
	assert.Equal(t, 2678400, resp.Cookies()[0].MaxAge)
	assert.Equal(t, "XSRF-TOKEN", resp.Cookies()[1].Name)
	assert.NotEqual(t, "", resp.Cookies()[1].Value, "xsrf cookie set")

	u := token.User{}
	err = json.Unmarshal(body, &u)
	assert.NoError(t, err)
	assert.Equal(t, token.User{Name: "blah", ID: "mock_myuser1", Picture: "http://example.com/custom.png", IP: ""}, u)

	tk := resp.Cookies()[0].Value
	jwtSvc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31})

	claims, err := jwtSvc.Parse(tk)
	require.NoError(t, err)
	t.Log(claims)
	assert.Equal(t, "remark42", claims.Issuer)
	assert.Equal(t, "remark", claims.Audience)

	// check admin user
	resp, err = client.Get(fmt.Sprintf("http://localhost:%d/login?site=remark", loginPort))
	assert.NoError(t, err)
	assert.Equal(t, 200, resp.StatusCode)
	body, err = io.ReadAll(resp.Body)
	assert.NoError(t, err)
	u = token.User{}
	err = json.Unmarshal(body, &u)
	assert.NoError(t, err)
	assert.Equal(t, token.User{Name: "blah", ID: "mock_myuser2", Picture: "http://example.com/ava12345.png",
		Attributes: map[string]any{"admin": true}}, u)

}

func TestOauth1LoginAudAndNoAva(t *testing.T) {
	loginPort, authPort := freePort(t), freePort(t)
	teardown := prepOauth1Test(t, loginPort, authPort)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}

	// aud is the alias of site, noava drops the provider's picture
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login?aud=remark&noava=1", loginPort))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	u := token.User{}
	require.NoError(t, json.Unmarshal(body, &u))
	assert.Equal(t, "mock_myuser1", u.ID)

	jwtSvc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31})
	claims, err := jwtSvc.Parse(resp.Cookies()[0].Value)
	require.NoError(t, err)

	// the second mock user has a picture the claims updater keeps; the avatar saver must get none
	resp2, err := client.Get(fmt.Sprintf("http://localhost:%d/login?aud=remark&noava=1", loginPort))
	require.NoError(t, err)
	defer resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	body, err = io.ReadAll(resp2.Body)
	require.NoError(t, err)
	u = token.User{}
	require.NoError(t, json.Unmarshal(body, &u))
	assert.Equal(t, "mock_myuser2", u.ID)
	assert.Equal(t, "http://example.com/fake.png", u.Picture, "the saver got no picture and made an identicon")
	assert.Equal(t, "remark", claims.Audience)
	assert.True(t, claims.NoAva)
}

func TestOauth1LoginSessionOnly(t *testing.T) {

	teardown := prepOauth1Test(t, loginPort, authPort)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.Nil(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}

	// check non-admin, session
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login?site=remark&session=1", loginPort))
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)
	assert.Equal(t, 2, len(resp.Cookies()))
	assert.Equal(t, "JWT", resp.Cookies()[0].Name)
	assert.NotEqual(t, "", resp.Cookies()[0].Value, "token set")
	assert.Equal(t, 0, resp.Cookies()[0].MaxAge)
	assert.Equal(t, "XSRF-TOKEN", resp.Cookies()[1].Name)
	assert.NotEqual(t, "", resp.Cookies()[1].Value, "xsrf cookie set")

	req, err := http.NewRequest("GET", "http://example.com", http.NoBody)
	require.Nil(t, err)

	req.AddCookie(resp.Cookies()[0])
	req.AddCookie(resp.Cookies()[1])
	req.Header.Add("X-XSRF-TOKEN", resp.Cookies()[1].Value)

	jwtService := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore)})
	res, _, err := jwtService.Get(req)
	require.Nil(t, err)
	assert.Equal(t, true, res.SessionOnly)
	t.Logf("%+v", res)
}

func TestOauth1Logout(t *testing.T) {

	teardown := prepOauth1Test(t, loginPort, authPort)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.Nil(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}

	req, err := http.NewRequest("GET", fmt.Sprintf("http://localhost:%d/logout", loginPort), http.NoBody)
	require.Nil(t, err)
	resp, err := client.Do(req)
	require.Nil(t, err)
	assert.Equal(t, 403, resp.StatusCode, "user not lagged in")

	req, err = http.NewRequest("GET", fmt.Sprintf("http://localhost:%d/logout", loginPort), http.NoBody)
	require.NoError(t, err)
	expiration := int(365 * 24 * time.Hour.Seconds()) //nolint
	req.AddCookie(&http.Cookie{Name: "JWT", Value: testJwtValid, HttpOnly: true, Path: "/", MaxAge: expiration, Secure: false})
	req.Header.Add("X-XSRF-TOKEN", "random id")
	resp, err = client.Do(req)
	require.Nil(t, err)
	require.Equal(t, 200, resp.StatusCode)

	assert.Equal(t, 2, len(resp.Cookies()))
	assert.Equal(t, "JWT", resp.Cookies()[0].Name, "token cookie cleared")
	assert.Equal(t, "", resp.Cookies()[0].Value)
	assert.Equal(t, "XSRF-TOKEN", resp.Cookies()[1].Name, "xsrf cookie cleared")
	assert.Equal(t, "", resp.Cookies()[1].Value)
}

func TestOauth1AuthHandlerReadsHandshakeFromCookieOnly(t *testing.T) {
	teardown := prepOauth1Test(t, 8963, 8964)
	defer teardown()

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	startLogin := func(t *testing.T) (callbackURL, handshake string) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		client := &http.Client{Jar: jar, Timeout: timeout * time.Second, CheckRedirect: noRedirect}
		resp, err := client.Get("http://localhost:8963/login?site=remark")
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusFound, resp.StatusCode)
		for _, c := range resp.Cookies() {
			if c.Name == "JWT" {
				handshake = c.Value
			}
		}
		require.NotEmpty(t, handshake)
		resp, err = client.Get(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusFound, resp.StatusCode)
		return resp.Header.Get("Location"), handshake
	}

	tbl := []struct {
		name string
		req  func(callbackURL, handshake string) *http.Request
	}{
		{name: "query", req: func(callbackURL, handshake string) *http.Request {
			r, err := http.NewRequest(http.MethodGet, callbackURL+"&token="+url.QueryEscape(handshake), http.NoBody)
			require.NoError(t, err)
			return r
		}},
		{name: "header", req: func(callbackURL, handshake string) *http.Request {
			r, err := http.NewRequest(http.MethodGet, callbackURL, http.NoBody)
			require.NoError(t, err)
			r.Header.Set("X-JWT", handshake)
			return r
		}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			callbackURL, handshake := startLogin(t)
			resp, err := (&http.Client{Timeout: timeout * time.Second}).Do(tt.req(callbackURL, handshake))
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
			for _, c := range resp.Cookies() {
				assert.NotEqual(t, "JWT", c.Name, "no session cookie for a handshake outside the cookie")
			}
		})
	}
}

func TestOauth1AuthHandlerRejectsClaimsWithoutHandshake(t *testing.T) {
	// regression: a session cookie on the callback dereferenced a nil handshake and panicked
	jwtSvc := token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, XSRFIgnoreMethods: []string{http.MethodGet}})
	teardown := prepOauth1Test(t, 8965, 8966, func(p *Params) { p.JwtService = jwtSvc })
	defer teardown()

	session, err := jwtSvc.Token(token.Claims{
		User: &token.User{ID: "mock_myuser1", Name: "name1"},
		StandardClaims: jwt.StandardClaims{
			Id:        "cid",
			Audience:  "remark42",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
			NotBefore: time.Now().Add(-1 * time.Minute).Unix(),
		},
	})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet,
		"http://localhost:8965/callback?oauth_token=sdjasd09AfdkzztyRadrdR&oauth_verifier=gsjad032ajjjOIU", http.NoBody)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "JWT", Value: session})
	resp, err := (&http.Client{Timeout: timeout * time.Second}).Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	for _, c := range resp.Cookies() {
		assert.NotEqual(t, "JWT", c.Name, "no session cookie for claims without a handshake")
	}
}

func TestOauth1AuthHandlerRejectsForeignHandshake(t *testing.T) {
	// regression: a login started at one provider could be finished on the callback of another
	checkCallbackRejectsForeignHandshake(t, "oauth_token=unused-code&oauth_verifier=unused-code",
		func(_ *testing.T, p Params, serverURL string) Provider {
			return initOauth1Handler(p, Oauth1Handler{name: "mock",
				conf: oauth1.Config{Endpoint: oauth1.Endpoint{AccessTokenURL: serverURL + "/access_token"}}})
		})
}

func TestOauth1InitProvider(t *testing.T) {
	params := Params{URL: "url", Cid: "cid", Csecret: "csecret", Issuer: "app-test"}
	provider := Oauth1Handler{name: "test"}
	res := initOauth1Handler(params, provider)
	assert.Equal(t, "cid", res.conf.ConsumerKey)
	assert.Equal(t, "csecret", res.conf.ConsumerSecret)
	assert.Equal(t, "test", res.name)
	assert.Equal(t, "app-test", res.Issuer)
}

func TestOauth1InvalidHandler(t *testing.T) {
	teardown := prepOauth1Test(t, loginPort, authPort)
	defer teardown()

	client := &http.Client{Timeout: timeout * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login_bad", loginPort))
	require.NoError(t, err)
	assert.Equal(t, 404, resp.StatusCode)

	resp, err = client.Post(fmt.Sprintf("http://localhost:%d/login", loginPort), "", nil)
	require.NoError(t, err)
	assert.Equal(t, 500, resp.StatusCode)
}

func TestOauth1MakeRedirURL(t *testing.T) {
	cases := []struct{ rootURL, route, out string }{
		{"localhost:8080/", "/my/auth/path/google", "localhost:8080/my/auth/path/callback"},
		{"localhost:8080", "/auth/google", "localhost:8080/auth/callback"},
		{"localhost:8080/", "/auth/google", "localhost:8080/auth/callback"},
		{"localhost:8080", "/", "localhost:8080/callback"},
		{"localhost:8080/", "/", "localhost:8080/callback"},
		{"mysite.com", "", "mysite.com/callback"},
	}

	for i := range cases {
		c := cases[i]
		oh := initOauth1Handler(Params{URL: c.rootURL}, Oauth1Handler{})
		assert.Equal(t, c.out, oh.makeRedirURL(c.route))
	}
}

// TestOauth1LoginFromRejectsExternalHost is the regression test for the
// redirect validator on the oauth1 path: with an allowlist policy enabled,
// /login?from=https://evil.example.com must NOT 302 to evil and must fall
// back to the user-info JSON response.
func TestOauth1LoginFromRejectsExternalHost(t *testing.T) {
	enablePolicy := func(p *Params) {
		p.AllowedRedirectHosts = token.AllowedHostsFunc(func() ([]string, error) { return nil, nil })
	}
	teardown := prepOauth1Test(t, loginPort, authPort, enablePolicy)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	client := &http.Client{Jar: jar, Timeout: timeout * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.HasPrefix(req.URL.Host, "localhost") {
				return fmt.Errorf("blocked external redirect to %s", req.URL)
			}
			return nil
		},
	}

	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login?site=remark&from=https://evil.example.com/phish", loginPort))
	require.NoError(t, err, "no external redirect expected -- fix should reject evil host")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"name":"blah"`)
	assert.NotContains(t, string(body), "evil.example.com")
}

func TestOauth1LoginDoesNotLogUserProfile(t *testing.T) {
	var logMu sync.Mutex
	logBuf := strings.Builder{}
	captureLog := func(p *Params) {
		p.L = logger.Func(func(format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(&logBuf, format, args...)
		})
	}
	teardown := prepOauth1Test(t, 8993, 8994, captureLog)
	defer teardown()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}

	resp, err := client.Get("http://localhost:8993/login?site=remark")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	logged := func() string {
		logMu.Lock()
		defer logMu.Unlock()
		return logBuf.String()
	}()
	assert.Contains(t, logged, "got raw user info keys=[email id name picture]")
	assert.Contains(t, logged, `user info id="mock_myuser1" name="blah" picture=true`)
	assert.NotContains(t, logged, "oauth-sensitive@example.com")
}

func TestOauth1LoginLogsUnparsableUserInfo(t *testing.T) {
	// a login failed on unparsable user info must log the parse error as its cause
	loginPort, authPort := 8973, 8974
	var logMu sync.Mutex
	logBuf := strings.Builder{}
	prov := initOauth1Handler(Params{URL: "url", Cid: "aFdj12348sdja", Csecret: "Dwehsq2387akss",
		JwtService: token.NewService(token.Opts{SecretReader: token.SecretFunc(mockKeyStore), SecureCookies: false,
			TokenDuration: time.Hour, CookieDuration: days31}),
		Issuer: "remark42", AvatarSaver: &mockAvatarSaver{},
		L: logger.Func(func(format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(&logBuf, format, args...)
		})},
		Oauth1Handler{
			name: "mock",
			conf: oauth1.Config{Endpoint: oauth1.Endpoint{
				RequestTokenURL: fmt.Sprintf("http://localhost:%d/login/oauth/request_token", authPort),
				AuthorizeURL:    fmt.Sprintf("http://localhost:%d/login/oauth/authorize", authPort),
				AccessTokenURL:  fmt.Sprintf("http://localhost:%d/login/oauth/access_token", authPort),
			}},
			infoURL: fmt.Sprintf("http://localhost:%d/user", authPort),
			mapUser: func(data UserData, _ []byte) token.User { return token.User{ID: "mock_" + data.Value("id")} },
		})
	svc := Service{Provider: prov}

	ts := &http.Server{Addr: fmt.Sprintf(":%d", loginPort), Handler: http.HandlerFunc(svc.Handler)} //nolint:gosec
	oauth := &http.Server{                                                                          //nolint:gosec
		Addr: fmt.Sprintf(":%d", authPort),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/login/oauth/request_token"):
				w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
				_, err := w.Write([]byte("oauth_token=rtok&oauth_token_secret=rsec&oauth_callback_confirmed=true"))
				assert.NoError(t, err)
			case strings.HasPrefix(r.URL.Path, "/login/oauth/authorize"):
				w.Header().Add("Location", fmt.Sprintf("http://localhost:%d/callback?oauth_token=rtok&oauth_verifier=ver",
					loginPort))
				w.WriteHeader(302)
			case strings.HasPrefix(r.URL.Path, "/login/oauth/access_token"):
				w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
				_, err := w.Write([]byte("oauth_token=atok&oauth_token_secret=asec"))
				assert.NoError(t, err)
			case strings.HasPrefix(r.URL.Path, "/user"):
				_, err := w.Write([]byte("<html>rate limited</html>"))
				assert.NoError(t, err)
			default:
				t.Fatalf("unexpected oauth request %s %s", r.Method, r.URL)
			}
		}),
	}
	startServer(t, oauth)
	startServer(t, ts)
	defer func() {
		assert.NoError(t, ts.Close())
		assert.NoError(t, oauth.Close())
	}()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, Timeout: timeout * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/login?site=remark", loginPort))
	require.NoError(t, err)
	defer func() { assert.NoError(t, resp.Body.Close()) }()

	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Empty(t, resp.Cookies())
	logMu.Lock()
	defer logMu.Unlock()
	assert.Contains(t, logBuf.String(), "invalid character '<'")
}

func prepOauth1Test(t *testing.T, loginPort, authPort int, paramOpts ...func(*Params)) func() { //nolint

	provider := Oauth1Handler{
		name: "mock",
		conf: oauth1.Config{
			Endpoint: oauth1.Endpoint{
				RequestTokenURL: fmt.Sprintf("http://localhost:%d/login/oauth/request_token", authPort),
				AuthorizeURL:    fmt.Sprintf("http://localhost:%d/login/oauth/authorize", authPort),
				AccessTokenURL:  fmt.Sprintf("http://localhost:%d/login/oauth/access_token", authPort),
			},
		},
		infoURL: fmt.Sprintf("http://localhost:%d/user", authPort),
		mapUser: func(data UserData, _ []byte) token.User {
			userInfo := token.User{
				ID:      "mock_" + data.Value("id"),
				Name:    data.Value("name"),
				Picture: data.Value("picture"),
			}
			return userInfo
		},
	}

	jwtService := token.NewService(token.Opts{
		SecretReader: token.SecretFunc(mockKeyStore), SecureCookies: false, TokenDuration: time.Hour, CookieDuration: days31,
		ClaimsUpd: token.ClaimsUpdFunc(func(claims token.Claims) token.Claims {
			if claims.User != nil {
				switch claims.User.ID {
				case "mock_myuser2":
					claims.User.SetBoolAttr("admin", true)
				case "mock_myuser1":
					claims.User.Picture = "http://example.com/custom.png"
				}
			}
			return claims
		}),
	})

	params := Params{URL: "url", Cid: "aFdj12348sdja", Csecret: "Dwehsq2387akss", JwtService: jwtService,
		Issuer: "remark42", AvatarSaver: &mockAvatarSaver{}, L: logger.Std}
	for _, opt := range paramOpts {
		opt(&params)
	}

	provider = initOauth1Handler(params, provider)
	svc := Service{Provider: provider}

	ts := &http.Server{Addr: fmt.Sprintf(":%d", loginPort), Handler: http.HandlerFunc(svc.Handler)} //nolint:gosec

	count := 0
	useIDs := []string{"myuser1", "myuser2"} // user for first ans second calls

	//nolint
	var (
		requestToken  = "sdjasd09AfdkzztyRadrdR"
		requestSecret = "asd34q129sjdklAJJAs"
		verifier      = "gsjad032ajjjOIU"
		accessToken   = "g0ZGZmNjVmOWI"
		accessSecret  = "qfr1239UJAkmpaf3l"
	)

	oauth := &http.Server{ //nolint:gosec
		Addr: fmt.Sprintf(":%d", authPort),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			log.Printf("[MOCK OAUTH] request %s %s %+v", r.Method, r.URL, r.Header)
			switch {
			case strings.HasPrefix(r.URL.Path, "/login/oauth/request_token"):
				w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
				_, err := fmt.Fprintf(w, `oauth_token=%s&oauth_token_secret=%s&oauth_callback_confirmed=true`, requestToken, requestSecret)
				if err != nil {
					w.WriteHeader(500)
					return
				}
			case strings.HasPrefix(r.URL.Path, "/login/oauth/authorize"):
				w.Header().Add("Location", fmt.Sprintf("http://localhost:%d/callback?oauth_token=%s&oauth_verifier=%s",
					loginPort, requestToken, verifier))
				w.WriteHeader(302)
			case strings.HasPrefix(r.URL.Path, "/login/oauth/access_token"):
				w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
				_, err := fmt.Fprintf(w, "oauth_token=%s&oauth_token_secret=%s", accessToken, accessSecret)
				if err != nil {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(200)
			case strings.HasPrefix(r.URL.Path, "/user"):
				res := fmt.Sprintf(`{
					"id": "%s",
					"name":"blah",
					"email":"oauth-sensitive@example.com",
					"picture":"http://exmple.com/pic1.png"
					}`, useIDs[count])
				count++
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_, err := w.Write([]byte(res))
				assert.NoError(t, err)
			default:
				t.Fatalf("unexpected oauth request %s %s", r.Method, r.URL)
			}
		}),
	}

	startServer(t, oauth)
	startServer(t, ts)

	return func() {
		assert.NoError(t, ts.Close())
		assert.NoError(t, oauth.Close())
	}
}

// oauth1 token requests take no context, so a deadline on the request becomes the client's timeout
func TestOauth1TokenClient(t *testing.T) {
	plain := httptest.NewRequest("GET", "/login", http.NoBody)
	client := &http.Client{Timeout: 5 * time.Second}
	assert.Same(t, client, tokenClient(plain, client), "no deadline, the client as it is")
	assert.Nil(t, tokenClient(plain, nil), "no deadline, the default client")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := plain.WithContext(ctx)
	got := tokenClient(r, client)
	assert.LessOrEqual(t, got.Timeout, 2*time.Second)
	assert.Greater(t, got.Timeout, time.Second)
	assert.Equal(t, 5*time.Second, client.Timeout, "the configured client is not changed")
	assert.LessOrEqual(t, tokenClient(r, nil).Timeout, 2*time.Second, "the default client gets the deadline too")

	// without a client of its own oauth1 uses http.DefaultClient, whose settings stay
	origDefault := *http.DefaultClient
	t.Cleanup(func() { *http.DefaultClient = origDefault })
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	http.DefaultClient.Timeout, http.DefaultClient.Jar = time.Second, jar
	got = tokenClient(r, nil)
	assert.Equal(t, time.Second, got.Timeout, "the default client's shorter timeout")
	assert.Same(t, jar, got.Jar, "the default client's settings")

	long, cancelLong := context.WithTimeout(context.Background(), time.Hour)
	defer cancelLong()
	assert.Equal(t, 5*time.Second, tokenClient(plain.WithContext(long), client).Timeout, "never longer than configured")
}
