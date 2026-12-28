package token

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// To generate a token, enter one of the tokens here into https://jwt.io, change the secret to one you're using in your test
// ("xyz 12345" here, "audsecret" for the aud "test_aud_only"), and alter the fields you want to be changed.

var (
	testJwtValid            = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJyZW1hcms0MiIsImF1ZCI6InRlc3Rfc3lzIiwiZXhwIjoyNzg5MTkxODIyLCJuYmYiOjE1MjY4ODQyMjIsImp0aSI6InJhbmRvbSBpZCIsInVzZXIiOnsibmFtZSI6Im5hbWUxIiwiaWQiOiJpZDEiLCJwaWN0dXJlIjoiaHR0cDovL2V4YW1wbGUuY29tL3BpYy5wbmciLCJpcCI6IjEyNy4wLjAuMSIsImVtYWlsIjoibWVAZXhhbXBsZS5jb20iLCJhdHRycyI6eyJib29sYSI6dHJ1ZSwic3RyYSI6InN0cmEtdmFsIn19LCJoYW5kc2hha2UiOnsic3RhdGUiOiIxMjM0NTYiLCJmcm9tIjoiZnJvbSIsImlkIjoibXlpZC0xMjM0NTYifX0.Ln7P2rEO-kWLN8AuKddWzjKC9l_kpw_yWfSO12MYo0o"
	testJwtValidNoHandshake = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJyZW1hcms0MiIsImF1ZCI6InRlc3Rfc3lzIiwiZXhwIjoyNzg5MTkxODIyLCJuYmYiOjE1MjY4ODQyMjIsImp0aSI6InJhbmRvbSBpZCIsInVzZXIiOnsibmFtZSI6Im5hbWUxIiwiaWQiOiJpZDEiLCJwaWN0dXJlIjoiaHR0cDovL2V4YW1wbGUuY29tL3BpYy5wbmciLCJpcCI6IjEyNy4wLjAuMSIsImVtYWlsIjoibWVAZXhhbXBsZS5jb20iLCJhdHRycyI6eyJib29sYSI6dHJ1ZSwic3RyYSI6InN0cmEtdmFsIn19fQ.D7fO3tzq3y-uSnh3Mae-Mqp8w9WdkH9s4zPTh44k8Gs"
	testJwtValidSess        = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJyZW1hcms0MiIsImF1ZCI6InRlc3Rfc3lzIiwiZXhwIjoyNzg5MTkxODIyLCJuYmYiOjE1MjY4ODQyMjIsImp0aSI6InJhbmRvbSBpZCIsInVzZXIiOnsibmFtZSI6Im5hbWUxIiwiaWQiOiJpZDEiLCJwaWN0dXJlIjoiaHR0cDovL2V4YW1wbGUuY29tL3BpYy5wbmciLCJpcCI6IjEyNy4wLjAuMSIsImVtYWlsIjoibWVAZXhhbXBsZS5jb20iLCJhdHRycyI6eyJib29sYSI6dHJ1ZSwic3RyYSI6InN0cmEtdmFsIn19LCJzZXNzX29ubHkiOnRydWV9.RtQ6uBksqtMTd9GDLJen_eDUlLAYLh9uH0GBO_OIf4M"
	testJwtExpired          = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE1MjY4ODc4MjIsImp0aSI6InJhbmRvbSBpZCIs" +
		"ImlzcyI6InJlbWFyazQyIiwibmJmIjoxNTI2ODg0MjIyLCJ1c2VyIjp7Im5hbWUiOiJuYW1lMSIsImlkIjoiaWQxIiwicGljdHVyZSI6IiI" +
		"sImFkbWluIjpmYWxzZX0sInN0YXRlIjoiMTIzNDU2IiwiZnJvbSI6ImZyb20ifQ.4_dCrY9ihyfZIedz-kZwBTxmxU1a52V7IqeJrOqTzE4"
	testJwtBadSign    = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0X3N5cyIsImV4cCI6Mjc4OTE5MTgyMiwianRpIjoicmFuZG9tIGlkIiwiaXNzIjoicmVtYXJrNDIiLCJuYmYiOjE1MjY4ODQyMjIsInVzZXIiOnsibmFtZSI6Im5hbWUxIiwiaWQiOiJpZDEiLCJwaWN0dXJlIjoiaHR0cDovL2V4YW1wbGUuY29tL3BpYy5wbmciLCJpcCI6IjEyNy4wLjAuMSIsImVtYWlsIjoibWVAZXhhbXBsZS5jb20iLCJhdHRycyI6eyJib29sYSI6dHJ1ZSwic3RyYSI6InN0cmEtdmFsIn19LCJoYW5kc2hha2UiOnsic3RhdGUiOiIxMjM0NTYiLCJmcm9tIjoiZnJvbSIsImlkIjoibXlpZC0xMjM0NTYifX0.PRuys_Ez2QWhAMp3on4Xpdc5rebKcL7-HGncvYsdYns"
	testJwtNbf        = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0X3N5cyIsImV4cCI6Mjc4OTE5MTgyMiwianRpIjoicmFuZG9tIGlkIiwiaXNzIjoicmVtYXJrNDIiLCJuYmYiOjk5OTk4ODQyMjUsInVzZXIiOnsibmFtZSI6Im5hbWUxIiwiaWQiOiJpZDEiLCJwaWN0dXJlIjoiaHR0cDovL2V4YW1wbGUuY29tL3BpYy5wbmciLCJpcCI6IjEyNy4wLjAuMSIsImVtYWlsIjoibWVAZXhhbXBsZS5jb20iLCJhdHRycyI6eyJib29sYSI6dHJ1ZSwic3RyYSI6InN0cmEtdmFsIn19LCJoYW5kc2hha2UiOnsic3RhdGUiOiIxMjM0NTYiLCJmcm9tIjoiZnJvbSIsImlkIjoibXlpZC0xMjM0NTYifX0.T-rdC9_-6iuh7iKTW3wN8rFezDPJhz5y2bYnXVjw3nk"
	testJwtNoneAlg    = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2p3dC1pZHAuZXhhbXBsZS5jb20iLCJzdWIiOiJtYWlsdG86bWlrZUBleGFtcGxlLmNvbSIsIm5iZiI6MTU0Njc0MzcxMSwiZXhwIjoxNTQ2NzQ3MzExLCJpYXQiOjE1NDY3NDM3MTEsImp0aSI6ImlkMTIzNDU2IiwidHlwIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9yZWdpc3RlciJ9."
	testJwtNoAud      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjI3ODkxOTE4MjIsImp0aSI6InJhbmRvbSBpZCIsImlzcyI6InJlbWFyazQyIiwibmJmIjoxNTI2ODg0MjIyLCJ1c2VyIjp7Im5hbWUiOiJuYW1lMSIsImlkIjoiaWQxIiwicGljdHVyZSI6Imh0dHA6Ly9leGFtcGxlLmNvbS9waWMucG5nIiwiaXAiOiIxMjcuMC4wLjEiLCJlbWFpbCI6Im1lQGV4YW1wbGUuY29tIiwiYXR0cnMiOnsiYm9vbGEiOnRydWUsInN0cmEiOiJzdHJhLXZhbCJ9fSwiaGFuZHNoYWtlIjp7InN0YXRlIjoiMTIzNDU2IiwiZnJvbSI6ImZyb20iLCJpZCI6Im15aWQtMTIzNDU2In19.pzRsCcZjH7MItUvnBmyGv74Qg3qx8vCGmsZP6lF_Z9A"
	testJwtValidAud   = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0X2F1ZF9vbmx5IiwiZXhwIjoyNzg5MTkxODIyLCJqdGkiOiJyYW5kb20gaWQiLCJpc3MiOiJyZW1hcms0MiIsIm5iZiI6MTUyNjg4NDIyMiwidXNlciI6eyJuYW1lIjoibmFtZTEiLCJpZCI6ImlkMSIsInBpY3R1cmUiOiJodHRwOi8vZXhhbXBsZS5jb20vcGljLnBuZyIsImlwIjoiMTI3LjAuMC4xIiwiZW1haWwiOiJtZUBleGFtcGxlLmNvbSIsImF0dHJzIjp7ImJvb2xhIjp0cnVlLCJzdHJhIjoic3RyYS12YWwifX0sImhhbmRzaGFrZSI6eyJzdGF0ZSI6IjEyMzQ1NiIsImZyb20iOiJmcm9tIiwiaWQiOiJteWlkLTEyMzQ1NiJ9fQ.Ll3uS2jvj_yYZms43_w6zJOdkDR305M4AiFVLXnSd7Y"
	testJwtNonAudSign = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJ0ZXN0X2F1ZF9vbmx5IiwiZXhwIjoyNzg5MTkxODIyLCJqdGkiOiJyYW5kb20gaWQiLCJpc3MiOiJyZW1hcms0MiIsIm5iZiI6MTUyNjg4NDIyMiwidXNlciI6eyJuYW1lIjoibmFtZTEiLCJpZCI6ImlkMSIsInBpY3R1cmUiOiJodHRwOi8vZXhhbXBsZS5jb20vcGljLnBuZyIsImlwIjoiMTI3LjAuMC4xIiwiZW1haWwiOiJtZUBleGFtcGxlLmNvbSIsImF0dHJzIjp7ImJvb2xhIjp0cnVlLCJzdHJhIjoic3RyYS12YWwifX0sImhhbmRzaGFrZSI6eyJzdGF0ZSI6IjEyMzQ1NiIsImZyb20iOiJmcm9tIiwiaWQiOiJteWlkLTEyMzQ1NiJ9fQ.kJc-U970h3j9riUhFLR9vN_YCUQwZ66tjk7zdC9OiUg"
)

var days31 = time.Hour * 24 * 31

const (
	jwtCustomCookieName  = "jc1"
	jwtCustomHeaderKey   = "jh1"
	xsrfCustomCookieName = "xc1"
	xsrfCustomHeaderKey  = "xh1"
)

func mockKeyStore(aud string) (string, error) {
	if aud == "test_aud_only" {
		return "audsecret", nil
	}
	return "xyz 12345", nil
}

func TestJWT_NewDefault(t *testing.T) {
	j := NewService(Opts{})
	assert.Equal(t, defaultJWTCookieName, j.JWTCookieName)
	assert.Equal(t, "", j.JWTCookieDomain)
	assert.Equal(t, defaultJWTHeaderKey, j.JWTHeaderKey)
	assert.Equal(t, defaultXSRFCookieName, j.XSRFCookieName)
	assert.Equal(t, defaultXSRFHeaderKey, j.XSRFHeaderKey)
	assert.Equal(t, []string{}, j.XSRFIgnoreMethods)
	assert.Equal(t, defaultIssuer, j.Issuer)
	assert.Equal(t, 15*time.Minute, j.TokenDuration)
	assert.Equal(t, 31*24*time.Hour, j.CookieDuration)
}

func TestJWT_NewNotDefault(t *testing.T) {
	var xsrfCustomIgnoreMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace}

	j := NewService(Opts{JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey, JWTCookieDomain: "blah.com",
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey, Issuer: "i1",
		XSRFIgnoreMethods: xsrfCustomIgnoreMethods,
	})
	assert.Equal(t, jwtCustomCookieName, j.JWTCookieName)
	assert.Equal(t, jwtCustomHeaderKey, j.JWTHeaderKey)
	assert.Equal(t, xsrfCustomCookieName, j.XSRFCookieName)
	assert.Equal(t, xsrfCustomHeaderKey, j.XSRFHeaderKey)
	assert.Equal(t, xsrfCustomIgnoreMethods, j.XSRFIgnoreMethods)
	assert.Equal(t, "i1", j.Issuer)
	assert.Equal(t, "blah.com", j.JWTCookieDomain)
}

func TestJWT_ParseWithoutSecretReader(t *testing.T) {
	_, err := NewService(Opts{}).Parse(testJwtValid)
	assert.EqualError(t, err, "secret reader not defined")
}

func TestJWT_NewPreservesNegativeDurationsAndEmptyMethods(t *testing.T) {
	j := NewService(Opts{
		TokenDuration:     -time.Minute,
		CookieDuration:    -time.Hour,
		XSRFIgnoreMethods: make([]string, 0, 1),
	})
	assert.Equal(t, -time.Minute, j.TokenDuration)
	assert.Equal(t, -time.Hour, j.CookieDuration)
	assert.Equal(t, []string{}, j.XSRFIgnoreMethods)
	assert.Equal(t, 1, cap(j.XSRFIgnoreMethods), "keep the empty slice supplied by the caller")
}

func TestJWT_Token(t *testing.T) {

	j := NewService(Opts{
		SecretReader:   SecretFunc(mockKeyStore),
		SecureCookies:  false,
		TokenDuration:  time.Hour,
		CookieDuration: days31,
		ClaimsUpd:      ClaimsUpdFunc(addTestAttrs),
	})

	claims := testClaims()
	res, err := j.Token(claims)
	assert.NoError(t, err)
	assert.Equal(t, testJwtValid, res)

	newClaims, _ := j.Parse(res)
	assert.Equal(t, claims, newClaims)
	fmt.Println(claims)
	fmt.Println(newClaims)

	j.SecretReader = nil
	_, err = j.Token(claims)
	assert.EqualError(t, err, "secret reader not defined")

	j.SecretReader = SecretFunc(func(string) (string, error) { return "", fmt.Errorf("err blah") })
	_, err = j.Token(claims)
	assert.EqualError(t, err, "can't get secret: err blah")

	j.SecretReader = SecretFunc(mockKeyStore)
	j.AudienceReader = AudienceFunc(func() ([]string, error) { return []string{"a1", "aa2"}, nil })
	_, err = j.Token(claims)
	assert.EqualError(t, err, `aud rejected: aud "test_sys" not allowed`)

	j.AudienceReader = AudienceFunc(func() ([]string, error) { return []string{"a1", "test_sys", "aa2"}, nil })
	_, err = j.Token(claims)
	assert.NoError(t, err, "aud test_sys allowed")

}

func TestJWT_SliceAttrAfterParse(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore)})
	claims := testClaims()
	claims.User = &User{ID: "id1", Name: "name1"}
	claims.User.SetSliceAttr("groups", []string{"g1", "g2"})
	tkn, err := j.Token(claims)
	require.NoError(t, err)

	parsed, err := j.Parse(tkn)
	require.NoError(t, err)
	assert.Equal(t, []string{"g1", "g2"}, parsed.User.SliceAttr("groups"))
}

func TestJWT_EmptySecret(t *testing.T) {
	secrets := map[string]string{"site1": "secret of site1"}
	j := NewService(Opts{AudSecrets: true, SecretReader: SecretFunc(func(aud string) (string, error) { return secrets[aud], nil })})

	claims := Claims{User: &User{ID: "id1", Name: "name1"}}
	claims.Audience = jwt.ClaimStrings{"site1"}
	tkn, err := j.Token(claims)
	require.NoError(t, err)
	_, err = j.Parse(tkn)
	require.NoError(t, err)

	claims.Audience = jwt.ClaimStrings{"site2"}
	_, err = j.Token(claims)
	require.EqualError(t, err, "can't get secret: it is empty")

	tkn, err = jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte{})
	require.NoError(t, err)
	_, err = j.Parse(tkn)
	require.EqualError(t, err, "can't get secret: it is empty")
}

func TestJWT_Parse(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore)})
	claims, err := j.Parse(testJwtValid)
	assert.NoError(t, err)
	assert.False(t, j.IsExpired(claims))
	assert.Equal(t, &User{Name: "name1", ID: "id1", Picture: "http://example.com/pic.png", IP: "127.0.0.1",
		Email: "me@example.com", Attributes: map[string]any{"boola": true, "stra": "stra-val"}}, claims.User)

	claims, err = j.Parse(testJwtExpired)
	assert.NoError(t, err)
	assert.True(t, j.IsExpired(claims))

	_, err = j.Parse(testJwtNbf)
	assert.EqualError(t, err, "token is not valid yet")

	_, err = j.Parse("bad")
	assert.Error(t, err, "bad token")

	_, err = j.Parse(testJwtBadSign)
	assert.EqualError(t, err, "can't parse token: token signature is invalid: signature is invalid")

	_, err = j.Parse(testJwtNoneAlg)
	assert.EqualError(t, err, "can't parse token: token is unverifiable: error while executing keyfunc: unexpected signing method: none")

	j = NewService(Opts{
		SecretReader: SecretFunc(func(string) (string, error) { return "bad 12345", nil }),
	})
	_, err = j.Parse(testJwtValid)
	assert.Error(t, err, "bad token", "valid token parsed with wrong secret")

	j = NewService(Opts{
		SecretReader: SecretFunc(func(string) (string, error) { return "", fmt.Errorf("err blah") }),
	})
	_, err = j.Parse(testJwtValid)
	assert.EqualError(t, err, "can't get secret: err blah")

}

func TestJWT_Set(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, Issuer: "remark42",
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd:  ClaimsUpdFunc(addTestAttrs),
		DisableIAT: true,
	})

	claims := testClaims()
	claims.Handshake = nil

	rr := httptest.NewRecorder()
	c, err := j.Set(rr, claims)
	assert.NoError(t, err)
	assert.Equal(t, claims, c)
	cookies := rr.Result().Cookies()
	t.Log(cookies)
	require.Equal(t, 2, len(cookies))
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)
	assert.Equal(t, testJwtValidNoHandshake, cookies[0].Value)
	assert.Equal(t, 31*24*3600, cookies[0].MaxAge)
	assert.Equal(t, xsrfCustomCookieName, cookies[1].Name)
	assert.Equal(t, "random id", cookies[1].Value)

	claims.SessionOnly = true
	rr = httptest.NewRecorder()
	_, err = j.Set(rr, claims)
	assert.NoError(t, err)
	cookies = rr.Result().Cookies()
	t.Log(cookies)
	require.Equal(t, 2, len(cookies))
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)
	assert.Equal(t, testJwtValidSess, cookies[0].Value)
	assert.Equal(t, 0, cookies[0].MaxAge)
	assert.Equal(t, xsrfCustomCookieName, cookies[1].Name)
	assert.Equal(t, "random id", cookies[1].Value)
	assert.Equal(t, "", cookies[0].Domain)

	j.DisableIAT = false
	rr = httptest.NewRecorder()
	_, err = j.Set(rr, claims)
	assert.NoError(t, err)
	cookies = rr.Result().Cookies()
	t.Log(cookies)
	require.Equal(t, 2, len(cookies))
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)
	assert.NotEqual(t, testJwtValidSess, cookies[0].Value, "iat changed the token")
	assert.Equal(t, "", rr.Result().Header.Get(jwtCustomHeaderKey), "no JWT header set")
}

func TestJWT_SetWithDomain(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, Issuer: "remark42",
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey, JWTCookieDomain: "example.com",
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd:  ClaimsUpdFunc(addTestAttrs),
		DisableIAT: true,
	})

	claims := testClaims()
	claims.Handshake = nil

	rr := httptest.NewRecorder()
	c, err := j.Set(rr, claims)
	assert.NoError(t, err)
	assert.Equal(t, claims, c)
	cookies := rr.Result().Cookies()
	t.Log(cookies)
	require.Equal(t, 2, len(cookies))
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)
	assert.Equal(t, "example.com", cookies[0].Domain)
	assert.Equal(t, testJwtValidNoHandshake, cookies[0].Value)
	assert.Equal(t, 31*24*3600, cookies[0].MaxAge)
	assert.Equal(t, xsrfCustomCookieName, cookies[1].Name)
	assert.Equal(t, "random id", cookies[1].Value)

}

// Most tests in this file run with SecureCookies false and the zero SameSite, which emits no attribute at
// all, and none looks at the domain of an expiry. So here all three are set, and checked on the pair Set writes
// and on the pair Reset writes, or the service could stop passing them through unnoticed. HttpOnly is asserted
// on the Set pair because the two differ deliberately: the token is hidden from JS, while the XSRF value has to
// be readable for the caller to echo it back in a header.
func TestJWT_CookieAttributesFromOpts(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: true,
		SameSite: http.SameSiteNoneMode, TokenDuration: time.Hour, CookieDuration: days31,
		Issuer: "remark42", JWTCookieName: jwtCustomCookieName, XSRFCookieName: xsrfCustomCookieName,
		JWTCookieDomain: "example.com", DisableIAT: true})

	checkPair := func(t *testing.T, cookies []*http.Cookie) {
		require.Len(t, cookies, 2)
		assert.Equal(t, jwtCustomCookieName, cookies[0].Name)
		assert.Equal(t, xsrfCustomCookieName, cookies[1].Name)
		for _, c := range cookies {
			assert.True(t, c.Secure, "%s lost Secure", c.Name)
			assert.Equal(t, http.SameSiteNoneMode, c.SameSite, "%s lost SameSite", c.Name)
			assert.Equal(t, "example.com", c.Domain, "%s lost Domain", c.Name)
		}
	}

	t.Run("set", func(t *testing.T) {
		claims := testClaims()
		claims.Handshake = nil

		rr := httptest.NewRecorder()
		_, err := j.Set(rr, claims)
		require.NoError(t, err)

		cookies := rr.Result().Cookies()
		checkPair(t, cookies)
		assert.True(t, cookies[0].HttpOnly, "the token must not be reachable from JS")
		assert.False(t, cookies[1].HttpOnly, "the caller reads this one to build the XSRF header")
	})

	t.Run("reset", func(t *testing.T) {
		rr := httptest.NewRecorder()
		j.Reset(rr)

		cookies := rr.Result().Cookies()
		checkPair(t, cookies)
		assert.True(t, cookies[0].HttpOnly, "a browser rejects a __Http- prefixed removal cookie without HttpOnly")
		for _, c := range cookies {
			assert.Empty(t, c.Value, "%s still carries a value", c.Name)
			assert.Equal(t, -1, c.MaxAge, "%s does not expire", c.Name)
		}
	})
}

func TestJWT_SendJWTHeader(t *testing.T) {

	j := NewService(Opts{
		SecretReader:   SecretFunc(mockKeyStore),
		SecureCookies:  false,
		TokenDuration:  time.Hour,
		CookieDuration: days31,
		ClaimsUpd:      ClaimsUpdFunc(addTestAttrs),
		DisableIAT:     true,
		SendJWTHeader:  true,
	})

	rr := httptest.NewRecorder()
	_, err := j.Set(rr, testClaims())
	assert.NoError(t, err)
	cookies := rr.Result().Cookies()
	t.Log(cookies)
	// cookies are set alongside header to support OAuth redirect flows
	require.Equal(t, 2, len(cookies), "cookies set alongside header")
	assert.Equal(t, "JWT", cookies[0].Name)
	assert.Equal(t, testJwtValid, cookies[0].Value)
	assert.Equal(t, "XSRF-TOKEN", cookies[1].Name)
	assert.Equal(t, "random id", cookies[1].Value)
	assert.Equal(t, testJwtValid, rr.Result().Header.Get("X-JWT"))
}

func TestJWT_SetProlonged(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, Issuer: "remark42",
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd: ClaimsUpdFunc(addTestAttrs),
	})

	claims := testClaims()
	claims.Handshake = nil
	claims.ExpiresAt = nil

	rr := httptest.NewRecorder()
	_, err := j.Set(rr, claims)
	assert.NoError(t, err)
	cookies := rr.Result().Cookies()
	t.Log(cookies)
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)

	cc, err := j.Parse(cookies[0].Value)
	assert.NoError(t, err)
	assert.True(t, cc.ExpiresAt.After(time.Now().UTC()))
}

func TestJWT_NoIssuer(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, Issuer: "xyz",
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd: ClaimsUpdFunc(addTestAttrs),
	})

	claims := testClaims()
	claims.Handshake = nil
	claims.Issuer = ""

	rr := httptest.NewRecorder()
	_, err := j.Set(rr, claims)
	assert.NoError(t, err)
	cookies := rr.Result().Cookies()
	t.Log(cookies)
	assert.Equal(t, jwtCustomCookieName, cookies[0].Name)

	cc, err := j.Parse(cookies[0].Value)
	assert.NoError(t, err)
	assert.Equal(t, "xyz", cc.Issuer)
}

func TestJWT_GetFromHeader(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd: ClaimsUpdFunc(addTestAttrs),
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Add(jwtCustomHeaderKey, testJwtValid)
	claims, token, err := j.Get(req)
	assert.NoError(t, err)
	assert.Equal(t, testJwtValid, token)
	assert.False(t, j.IsExpired(claims))
	assert.Equal(t, &User{Name: "name1", ID: "id1", Picture: "http://example.com/pic.png", IP: "127.0.0.1",
		Email: "me@example.com", Audience: "test_sys",
		Attributes: map[string]any{"boola": true, "stra": "stra-val"}}, claims.User)
	assert.Equal(t, "remark42", claims.Issuer)

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Add(jwtCustomHeaderKey, testJwtExpired)
	_, _, err = j.Get(req)
	assert.Error(t, err)

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Add(jwtCustomHeaderKey, "bad bad token")
	_, _, err = j.Get(req)
	require.NotNil(t, err)
	assert.True(t, strings.Contains(err.Error(), "failed to get token: can't parse token: token is malformed: token contains an invalid number of segments"), err.Error())
}

func TestJWT_GetFromQuery(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		ClaimsUpd: ClaimsUpdFunc(addTestAttrs),
	})

	req := httptest.NewRequest("GET", "/blah?token="+testJwtValid, nil)
	claims, token, err := j.Get(req)
	assert.NoError(t, err)
	assert.Equal(t, testJwtValid, token)
	assert.False(t, j.IsExpired(claims))
	assert.Equal(t, &User{Name: "name1", ID: "id1", Picture: "http://example.com/pic.png", IP: "127.0.0.1",
		Email: "me@example.com", Audience: "test_sys",
		Attributes: map[string]any{"boola": true, "stra": "stra-val"}}, claims.User)
	assert.Equal(t, "remark42", claims.Issuer)

	req = httptest.NewRequest("GET", "/blah?token="+testJwtExpired, nil)
	_, _, err = j.Get(req)
	assert.Error(t, err)

	req = httptest.NewRequest("GET", "/blah?token=blah", nil)
	_, _, err = j.Get(req)
	require.NotNil(t, err)
	assert.True(t, strings.Contains(err.Error(), "failed to get token: can't parse token: token is malformed: token contains an invalid number of segments"), err.Error())
}

func TestJWT_GetFromQueryDisabled(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), TokenDuration: time.Hour, CookieDuration: days31,
		DisableJWTQuery: true})

	req := httptest.NewRequest("GET", "/blah?token="+testJwtValid, http.NoBody)
	_, _, err := j.Get(req)
	require.Error(t, err, "a valid token in the query alone is not read")
	assert.Contains(t, err.Error(), "token cookie was not presented")

	req = httptest.NewRequest("GET", "/blah?token=blah", http.NoBody)
	req.Header.Add("X-JWT", testJwtValid)
	_, token, err := j.Get(req)
	require.NoError(t, err, "a token in the query does not stand in front of the header")
	assert.Equal(t, testJwtValid, token)

	req = httptest.NewRequest("GET", "/blah?token="+testJwtExpired, http.NoBody)
	req.AddCookie(&http.Cookie{Name: "JWT", Value: testJwtValid})
	req.Header.Add("X-XSRF-TOKEN", "random id")
	claims, token, err := j.Get(req)
	require.NoError(t, err, "a token in the query does not stand in front of the cookie")
	assert.Equal(t, testJwtValid, token)
	assert.Equal(t, "id1", claims.User.ID)

	j.DisableJWTQuery = false
	req = httptest.NewRequest("GET", "/blah?token="+testJwtValid, http.NoBody)
	_, token, err = j.Get(req)
	require.NoError(t, err, "without the option the query is read as before")
	assert.Equal(t, testJwtValid, token)
}

func TestJWT_GetFailed(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false})
	req := httptest.NewRequest("GET", "/", nil)
	_, _, err := j.Get(req)
	assert.Error(t, err, "token cookie was not presented")
}

func TestJWT_SetAndGetWithCookies(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd: ClaimsUpdFunc(addTestAttrs),
	})

	claims := testClaims()
	claims.SessionOnly = true

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/valid" {
			_, e := j.Set(w, claims)
			require.NoError(t, e)
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/valid")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, 200, resp.StatusCode)

	req := httptest.NewRequest("GET", "/valid", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id")
	got, _, err := j.Get(req)
	require.NoError(t, err)
	assert.Equal(t, &User{Name: "name1", ID: "id1", Picture: "http://example.com/pic.png", IP: "127.0.0.1",
		Email: "me@example.com", Audience: "test_sys",
		Attributes: map[string]any{"boola": true, "stra": "stra-val"}}, got.User)
	assert.Equal(t, "remark42", got.Issuer)
	assert.True(t, got.SessionOnly)
	t.Log(resp.Cookies())
}

func TestJWT_GetWithSeveralCookies(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), JWTCookieName: jwtCustomCookieName,
		XSRFHeaderKey: xsrfCustomHeaderKey})
	tokenFor := func(id, name string) string {
		c := testClaims()
		c.ID = id
		c.Handshake = nil
		c.User.Name = name
		tkn, err := j.Token(c)
		require.NoError(t, err)
		return tkn
	}
	first, second, refreshed := tokenFor("id-first", "first"), tokenFor("id-second", "second"), tokenFor("id-old", "old")

	oldClaims := testClaims()
	oldClaims.ID = "id-old"
	oldClaims.Handshake = nil
	oldClaims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-days31 - time.Minute))
	tooOld, err := j.Token(oldClaims)
	require.NoError(t, err)

	other := NewService(Opts{SecretReader: SecretFunc(func(string) (string, error) { return "other secret", nil })})
	otherSigned, err := other.Token(testClaims())
	require.NoError(t, err)

	handshakeClaims := testClaims()
	handshakeClaims.User = nil
	handshake, err := j.Token(handshakeClaims)
	require.NoError(t, err)

	singleErr := func(v string) string {
		req := httptest.NewRequest("GET", "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: jwtCustomCookieName, Value: v})
		_, _, getErr := j.Get(req)
		require.Error(t, getErr)
		return getErr.Error()
	}

	junk := func(n int) []string {
		res := make([]string, n)
		for i := range res {
			res[i] = fmt.Sprintf("junk%d", i)
		}
		return res
	}

	tbl := []struct {
		name        string
		cookies     []string
		xsrf        string
		disableXSRF bool
		wantToken   string
		wantErr     string
	}{
		{name: "single cookie", cookies: []string{first}, xsrf: "id-first", wantToken: first},
		{name: "single cookie, xsrf mismatch", cookies: []string{first}, xsrf: "id-second", wantErr: "xsrf mismatch"},
		{name: "foreign cookie first", cookies: []string{"foreign", first}, xsrf: "id-first", wantToken: first},
		{name: "empty cookie first", cookies: []string{"", first}, xsrf: "id-first", wantToken: first},
		{name: "cookie signed with another secret first", cookies: []string{otherSigned, first}, xsrf: "id-first",
			wantToken: first},
		{name: "xsrf header matches the second", cookies: []string{first, second}, xsrf: "id-second", wantToken: second},
		{name: "xsrf header matches neither", cookies: []string{first, second}, xsrf: "id-other", wantErr: "xsrf mismatch"},
		{name: "no xsrf header", cookies: []string{"foreign", first, second}, disableXSRF: true, wantToken: first},
		{name: "no xsrf header, too old cookie first", cookies: []string{tooOld, first}, disableXSRF: true, wantToken: first},
		{name: "no xsrf header, only too old cookies", cookies: []string{tooOld, tooOld}, disableXSRF: true,
			wantErr: "token expired too long ago to be refreshed"},
		{name: "xsrf header matches the too old cookie", cookies: []string{first, tooOld}, xsrf: "id-old",
			wantErr: "token expired too long ago to be refreshed"},
		{name: "xsrf header matches a too old cookie and its refreshed copy", cookies: []string{tooOld, first, refreshed},
			xsrf: "id-old", wantToken: refreshed},
		{name: "handshake after a foreign cookie", cookies: []string{"foreign", handshake}, wantToken: handshake},
		{name: "valid cookie at the limit", cookies: append(junk(maxJWTCookies-1), first), xsrf: "id-first",
			wantToken: first},
		{name: "valid cookie past the limit", cookies: append(junk(maxJWTCookies), first), xsrf: "id-first",
			wantErr: singleErr("junk0")},
		{name: "no cookie parses", cookies: []string{"foreign", "junk"}, xsrf: "id-first", wantErr: singleErr("foreign")},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			j.DisableXSRF = tt.disableXSRF
			req := httptest.NewRequest("GET", "/", http.NoBody)
			for _, v := range tt.cookies {
				req.AddCookie(&http.Cookie{Name: jwtCustomCookieName, Value: v})
			}
			if tt.xsrf != "" {
				req.Header.Set(xsrfCustomHeaderKey, tt.xsrf)
			}
			claims, tkn, err := j.Get(req)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantToken, tkn)
			want, err := j.Parse(tt.wantToken)
			require.NoError(t, err)
			assert.Equal(t, want.ID, claims.ID)
		})
	}
}

func TestJWT_SetAndGetWithXsrfMismatch(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd:  ClaimsUpdFunc(addTestAttrs),
		Issuer:     "remark42",
		DisableIAT: true,
	})

	claims := testClaims()
	claims.SessionOnly = true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/valid" {
			_, e := j.Set(w, claims)
			require.NoError(t, e)
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/valid")
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)

	req := httptest.NewRequest("GET", "/valid", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id wrong")
	_, _, err = j.Get(req)
	assert.EqualError(t, err, "xsrf mismatch")

	j.DisableXSRF = true
	req = httptest.NewRequest("GET", "/valid", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id wrong")
	c, _, err := j.Get(req)
	require.NoError(t, err, "xsrf mismatch, but ignored")
	claims.User.Audience = c.Audience[0] // set aud to user because we don't do the normal Get call
	assert.Equal(t, claims, c)
}

func TestJWT_GetWithXsrfMismatchOnIgnoredMethod(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd:  ClaimsUpdFunc(addTestAttrs),
		Issuer:     "remark42",
		DisableIAT: true,
	})

	claims := testClaims()
	claims.SessionOnly = true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/valid" {
			_, e := j.Set(w, claims)
			require.NoError(t, e)
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/valid")
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)

	j.XSRFIgnoreMethods = []string{"GET"}
	req := httptest.NewRequest("GET", "/valid", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id wrong")
	_, _, err = j.Get(req)
	require.NoError(t, err, "xsrf mismatch, but ignored")

	j.DisableXSRF = true
	j.XSRFIgnoreMethods = []string{}
	req = httptest.NewRequest("GET", "/valid", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id wrong")
	c, _, err := j.Get(req)
	require.NoError(t, err, "xsrf mismatch, but ignored")
	claims.User.Audience = c.Audience[0] // set aud to user because we don't do the normal Get call
	assert.Equal(t, claims, c)
}

func TestJWT_SetAndGetWithCookiesExpired(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		ClaimsUpd:  ClaimsUpdFunc(addTestAttrs),
		DisableIAT: true,
	})

	claims := testClaims()
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	claims.NotBefore = jwt.NewNumericDate(time.Date(2018, 5, 21, 1, 30, 22, 0, time.Local))
	claims.SessionOnly = true

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/expired" {
			_, e := j.Set(w, claims)
			require.NoError(t, e)
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/expired")
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)

	req := httptest.NewRequest("GET", "/expired", nil)
	req.AddCookie(resp.Cookies()[0])
	req.Header.Add(xsrfCustomHeaderKey, "random id")
	r, _, err := j.Get(req)
	assert.NoError(t, err)
	assert.True(t, j.IsExpired(r))
}

func TestJWT_GetExpiredCookieAgeLimit(t *testing.T) {
	ago := func(d time.Duration) func(*Claims) {
		return func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-d)) }
	}
	tbl := []struct {
		name           string
		cookieDuration time.Duration
		update         func(c *Claims)
		wantErr        string
	}{
		{name: "before the limit", cookieDuration: time.Hour, update: ago(59 * time.Minute)},
		{name: "after the limit", cookieDuration: time.Hour, update: ago(61 * time.Minute),
			wantErr: "token expired too long ago to be refreshed"},
		{name: "before the default limit", update: ago(days31 - time.Minute)},
		{name: "after the default limit", update: ago(days31 + time.Minute),
			wantErr: "token expired too long ago to be refreshed"},
		{name: "session only, after the limit", cookieDuration: time.Hour,
			update:  func(c *Claims) { ago(61 * time.Minute)(c); c.SessionOnly = true },
			wantErr: "token expired too long ago to be refreshed"},
		{name: "not expired, negative duration", cookieDuration: -time.Hour, update: ago(-time.Minute)},
		{name: "no expiration", cookieDuration: time.Hour, update: func(c *Claims) { c.ExpiresAt = nil }},
		{name: "zero expiration", cookieDuration: time.Hour,
			update: func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Unix(0, 0)) }},
		{name: "handshake without a user, after the limit", cookieDuration: time.Hour,
			update: func(c *Claims) {
				ago(61 * time.Minute)(c)
				c.User, c.Handshake = nil, &Handshake{State: "123456"}
			}},
	}

	for _, tt := range tbl {
		for _, disableXSRF := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, disableXSRF=%v", tt.name, disableXSRF), func(t *testing.T) {
				j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), CookieDuration: tt.cookieDuration,
					DisableXSRF: disableXSRF})
				claims := testClaims()
				claims.Handshake = nil
				tt.update(&claims)
				tkn, err := j.Token(claims)
				require.NoError(t, err)

				req := httptest.NewRequest("GET", "/", http.NoBody)
				req.AddCookie(&http.Cookie{Name: "JWT", Value: tkn})
				req.Header.Set("X-XSRF-TOKEN", claims.ID)
				_, got, err := j.Get(req)
				if tt.wantErr != "" {
					require.EqualError(t, err, tt.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tkn, got)
			})
		}
	}
}

func TestJWT_Reset(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		JWTCookieName: jwtCustomCookieName, JWTHeaderKey: jwtCustomHeaderKey,
		XSRFCookieName: xsrfCustomCookieName, XSRFHeaderKey: xsrfCustomHeaderKey,
		TokenDuration: time.Hour, CookieDuration: days31,
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/valid" {
			j.Reset(w)
			w.WriteHeader(200)
		}
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/valid")
	require.Nil(t, err)
	assert.Equal(t, 200, resp.StatusCode)

	assert.Equal(t, "jc1=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly", resp.Header.Get("Set-Cookie"))
	assert.Equal(t, "0", resp.Header.Get("Content-Length"))
}

func TestJWT_Validator(t *testing.T) {
	ch := ValidatorFunc(func(token string, claims Claims) bool {
		return token == "good"
	})
	assert.True(t, ch.Validate("good", Claims{}))
	assert.False(t, ch.Validate("bad", Claims{}))
}

func TestClaims_String(t *testing.T) {
	s := testClaims().String()
	assert.True(t, strings.Contains(s, `"aud":"test_sys"`))
	assert.True(t, strings.Contains(s, `"exp":2789191822`))
	assert.True(t, strings.Contains(s, `"jti":"random id"`))
	assert.True(t, strings.Contains(s, `"iss":"remark42"`))
	assert.True(t, strings.Contains(s, `"nbf":1526884222`))
	assert.True(t, strings.Contains(s, `"user":`))
	assert.True(t, strings.Contains(s, `"name":"name1"`))
	assert.True(t, strings.Contains(s, `"picture":"http://example.com/pic.png"`))
}

func TestAudience(t *testing.T) {

	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31,
	})

	c := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Audience: []string{"au1"},
			Issuer:   "test iss",
		},
	}

	assert.NoError(t, j.checkAuds(&c, nil), "any aud allowed")

	err := j.checkAuds(&c, AudienceFunc(func() ([]string, error) { return []string{"xxx", "yyy"}, nil }))
	assert.EqualError(t, err, `aud "au1" not allowed`)

	err = j.checkAuds(&c, AudienceFunc(func() ([]string, error) { return []string{"xxx", "yyy", "au1"}, nil }))
	assert.NoError(t, err, `au1 allowed`)
}

func TestJWT_TokenWithoutAudience(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), TokenDuration: time.Hour, CookieDuration: days31})
	claims := Claims{User: &User{ID: "id1", Name: "name1"}}

	_, err := j.Token(claims)
	require.EqualError(t, err, "aud rejected: no audience provided")

	rr := httptest.NewRecorder()
	_, err = j.Set(rr, claims)
	require.EqualError(t, err, "failed to make token token: aud rejected: no audience provided")
	assert.Empty(t, rr.Result().Cookies(), "no cookie set for a rejected token")
}

func TestJWT_AudienceEncoding(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), TokenDuration: time.Hour, CookieDuration: days31})

	// the service leaves the golang-jwt package default alone for other code in the process
	b, err := json.Marshal(jwt.ClaimStrings{"a"})
	require.NoError(t, err)
	assert.JSONEq(t, `["a"]`, string(b))

	// a type embedding Claims keeps its own fields when encoded
	type appClaims struct {
		Claims
		TenantID string `json:"tenant_id"`
	}
	b, err = json.Marshal(appClaims{Claims: Claims{User: &User{ID: "id1"}}, TenantID: "t1"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"user":{"id":"id1","name":"","picture":""},"tenant_id":"t1"}`, string(b))

	payload := func(tkn string) map[string]any {
		parts := strings.Split(tkn, ".")
		require.Len(t, parts, 3)
		data, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		res := map[string]any{}
		require.NoError(t, json.Unmarshal(data, &res))
		return res
	}

	tbl := []struct {
		name string
		aud  []string
		wire any
	}{
		{name: "single audience is a string", aud: []string{"site1"}, wire: "site1"},
		{name: "several audiences are an array", aud: []string{"site1", "site2"}, wire: []any{"site1", "site2"}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			claims := Claims{RegisteredClaims: jwt.RegisteredClaims{Audience: tt.aud, Issuer: "iss1"}, User: &User{ID: "id1"}}
			tkn, err := j.Token(claims)
			require.NoError(t, err)
			assert.Equal(t, tt.wire, payload(tkn)["aud"])

			parsed, err := j.Parse(tkn)
			require.NoError(t, err)
			assert.Equal(t, jwt.ClaimStrings(tt.aud), parsed.Audience)
		})
	}
}

func TestJWT_BlankAud(t *testing.T) {
	update := func(aud string) ClaimsUpdater {
		return ClaimsUpdFunc(func(claims Claims) Claims {
			claims.Audience = []string{aud}
			return claims
		})
	}
	tests := []struct {
		name, aud  string
		audSecrets bool
		upd        ClaimsUpdater
		wantErr    string
	}{
		{name: "one secret", aud: ""},
		{name: "secret per aud, empty", aud: "", audSecrets: true, wantErr: "aud rejected: empty aud"},
		{name: "secret per aud, spaces", aud: "  ", audSecrets: true, wantErr: "aud rejected: empty aud"},
		{name: "secret per aud, set by the updater", aud: "", audSecrets: true, upd: update("test_sys")},
		{name: "secret per aud, cleared by the updater", aud: "test_sys", audSecrets: true, upd: update(""), wantErr: "aud rejected: empty aud"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := NewService(Opts{AudSecrets: tt.audSecrets, ClaimsUpd: tt.upd,
				SecretReader: SecretFunc(func(string) (string, error) { return "secret", nil })})
			claims := testClaims()
			claims.Audience = []string{tt.aud}
			res, err := j.Token(claims)
			rr := httptest.NewRecorder()
			_, setErr := j.Set(rr, claims)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				require.ErrorContains(t, setErr, tt.wantErr)
				assert.Empty(t, rr.Header(), "no cookie to replace a working one")
				return
			}
			require.NoError(t, err)
			require.NoError(t, setErr)
			_, err = j.Parse(res)
			require.NoError(t, err)
		})
	}
}

func TestAudReader(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, AudSecrets: true,
	})

	a, err := j.aud(testJwtValid)
	require.NoError(t, err)
	assert.Equal(t, "test_sys", a)

	a, err = j.aud(testJwtBadSign)
	require.NoError(t, err)
	assert.Equal(t, "test_sys", a)

	_, err = j.aud(testJwtNoAud)
	assert.EqualError(t, err, "empty aud")

	_, err = j.aud("blah bad bad")
	assert.EqualError(t, err, "can't pre-parse token: token is malformed: token contains an invalid number of segments")
}

func TestParseWithAud(t *testing.T) {
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: false,
		TokenDuration: time.Hour, CookieDuration: days31, AudSecrets: true,
	})

	claims, err := j.Parse(testJwtValid)
	assert.NoError(t, err)
	assert.False(t, j.IsExpired(claims))
	assert.Equal(t, &User{Name: "name1", ID: "id1", Picture: "http://example.com/pic.png", IP: "127.0.0.1",
		Email: "me@example.com", Attributes: map[string]any{"boola": true, "stra": "stra-val"}}, claims.User)

	claims, err = j.Parse(testJwtValidAud)
	assert.NoError(t, err)
	assert.Equal(t, "test_aud_only", claims.Audience[0])

	claims, err = j.Parse(testJwtNonAudSign)
	assert.EqualError(t, err, "can't parse token: token signature is invalid: signature is invalid")
}

func testClaims() Claims {
	return Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "random id",
			Issuer:    "remark42",
			Audience:  []string{"test_sys"},
			ExpiresAt: jwt.NewNumericDate(time.Date(2058, 5, 21, 7, 30, 22, 0, time.UTC).Local()),
			NotBefore: jwt.NewNumericDate(time.Date(2018, 5, 21, 6, 30, 22, 0, time.UTC).Local()),
		},

		User: &User{
			ID:      "id1",
			Name:    "name1",
			IP:      "127.0.0.1",
			Email:   "me@example.com",
			Picture: "http://example.com/pic.png",
		},

		Handshake: &Handshake{
			From:  "from",
			State: "123456",
			ID:    "myid-123456",
		},
	}
}

func addTestAttrs(c Claims) Claims {
	c.User.SetStrAttr("stra", "stra-val")
	c.User.SetBoolAttr("boola", true)
	return c
}

func TestJWT_PartitionedCookies(t *testing.T) {
	// CHIPS keys a cookie to the embedding top-level site as well as its own, which is the only
	// form of third-party cookie browsers still accept. Both Set and Reset have to carry it: a
	// partitioned cookie and an unpartitioned expiry are different cookies to the browser, so
	// clearing without the attribute leaves the original in place and the user signed in.
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: true,
		SameSite: http.SameSiteNoneMode, PartitionedCookies: true,
		TokenDuration: time.Hour, CookieDuration: days31,
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			_, err := j.Set(w, testClaims())
			require.NoError(t, err)
		}
		if r.URL.Path == "/reset" {
			j.Reset(w)
		}
		w.WriteHeader(200)
	}))
	defer ts.Close()

	t.Run("set writes both cookies partitioned after expiring any legacy pair", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/set")
		require.NoError(t, err)
		defer resp.Body.Close()

		cookies := resp.Header.Values("Set-Cookie")
		require.Len(t, cookies, 4, "the legacy pair is expired, then the JWT and the XSRF cookie are written")
		for _, c := range cookies[:2] {
			assert.Contains(t, c, "Max-Age=0", "%s has to be an expiry", c)
			assert.NotContains(t, c, "Partitioned", "%s has to address the legacy cookie", c)
		}
		assert.Contains(t, cookies[0], "HttpOnly", "a __Http- prefixed JWT name is only expired with HttpOnly set")
		for _, c := range cookies[2:] {
			assert.NotContains(t, c, "Max-Age=0", "%s has to be the live cookie", c)
			assert.Contains(t, c, "Partitioned", "%s has to be partitioned", c)
			assert.Contains(t, c, "Secure", "browsers reject Partitioned without Secure: %s", c)
			assert.Contains(t, c, "SameSite=None", "a partitioned cookie is a cross-site one: %s", c)
		}
	})

	t.Run("reset clears the partitioned pair and any legacy one", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/reset")
		require.NoError(t, err)
		defer resp.Body.Close()

		cookies := resp.Header.Values("Set-Cookie")
		require.Len(t, cookies, 4, "each name is expired in both its partitioned and legacy form")

		var partitioned, legacy int
		for _, c := range cookies {
			assert.Contains(t, c, "Max-Age=0", "%s has to be an expiry", c)
			if strings.Contains(c, "Partitioned") {
				partitioned++
				continue
			}
			legacy++
		}
		// a partitioned expiry does not match a cookie stored before the option was turned on, and
		// that stale cookie is expired-but-signed, so the refresh path would sign the reader back in
		assert.Equal(t, 2, partitioned, "the partitioned pair has to be cleared")
		assert.Equal(t, 2, legacy, "so does any pair written before the option was enabled")
	})
}

func TestJWT_PartitionedCookiesReplaceLegacyOnSet(t *testing.T) {
	// a deployment turns the option on while readers still hold cookies written before it. The
	// browser keeps that unpartitioned pair next to the partitioned one and sends it first, so a
	// refresh has to expire it, or Get keeps reading the stale claims and the refreshed ones never
	// reach the reader
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: true,
		SameSite: http.SameSiteNoneMode, PartitionedCookies: true, DisableXSRF: true,
		TokenDuration: time.Hour, CookieDuration: days31,
	})

	claimsNamed := func(name string) Claims {
		c := testClaims()
		c.Handshake = nil
		c.User.Name = name
		return c
	}
	legacyToken, err := j.Token(claimsNamed("legacy"))
	require.NoError(t, err)

	// what the middleware does on refresh: read the claims the request carries, write updated ones
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _, getErr := j.Get(r)
		require.NoError(t, getErr)
		assert.Equal(t, "legacy", claims.User.Name)
		_, setErr := j.Set(w, claimsNamed("refreshed"))
		require.NoError(t, setErr)
	}))
	defer ts.Close()

	// both forms, legacy first, the way the browser sends them
	req, err := http.NewRequest("GET", ts.URL, http.NoBody)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: j.JWTCookieName, Value: legacyToken})
	req.AddCookie(&http.Cookie{Name: j.JWTCookieName, Value: legacyToken})
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// a jar applying the response's Set-Cookie headers in order, keyed the way the browser keys them
	apply := func(jar map[string]string, key func(c *http.Cookie) string) {
		for _, c := range resp.Cookies() {
			if c.MaxAge < 0 {
				delete(jar, key(c))
				continue
			}
			jar[key(c)] = c.Value
		}
	}
	nameIn := func(token string) string {
		claims, parseErr := j.Parse(token)
		require.NoError(t, parseErr)
		return claims.User.Name
	}

	t.Run("a browser with CHIPS is left with the partitioned pair only", func(t *testing.T) {
		jar := map[string]string{
			j.JWTCookieName: legacyToken, j.XSRFCookieName: "legacy-xsrf",
			j.JWTCookieName + " partitioned": legacyToken, j.XSRFCookieName + " partitioned": "legacy-xsrf",
		}
		apply(jar, func(c *http.Cookie) string {
			if c.Partitioned {
				return c.Name + " partitioned"
			}
			return c.Name
		})
		assert.NotContains(t, jar, j.JWTCookieName, "the legacy JWT is sent first and would shadow the refresh")
		assert.NotContains(t, jar, j.XSRFCookieName, "the legacy XSRF cookie goes with it")
		require.Contains(t, jar, j.JWTCookieName+" partitioned")
		assert.Equal(t, "refreshed", nameIn(jar[j.JWTCookieName+" partitioned"]))
		assert.Equal(t, testClaims().ID, jar[j.XSRFCookieName+" partitioned"])
	})

	t.Run("a browser without CHIPS keeps the refreshed session", func(t *testing.T) {
		// Partitioned is ignored there, so the expiry and the new cookie address the same cookie and
		// the expiry has to come first
		jar := map[string]string{j.JWTCookieName: legacyToken, j.XSRFCookieName: "legacy-xsrf"}
		apply(jar, func(c *http.Cookie) string { return c.Name })
		require.Contains(t, jar, j.JWTCookieName, "the expiry must not remove the session written in the same response")
		assert.Equal(t, "refreshed", nameIn(jar[j.JWTCookieName]))
		assert.Equal(t, testClaims().ID, jar[j.XSRFCookieName])
	})
}

func TestJWT_PartitionedCookiesOffByDefault(t *testing.T) {
	// every existing deployment has to keep writing byte-identical cookies
	j := NewService(Opts{SecretReader: SecretFunc(mockKeyStore), SecureCookies: true,
		SameSite: http.SameSiteNoneMode, TokenDuration: time.Hour, CookieDuration: days31,
	})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := j.Set(w, testClaims())
		require.NoError(t, err)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/")
	require.NoError(t, err)
	defer resp.Body.Close()

	cookies := resp.Header.Values("Set-Cookie")
	require.Len(t, cookies, 2, "without a length check this passes when Set writes nothing")
	for _, c := range cookies {
		assert.NotContains(t, c, "Partitioned", "%s must stay unpartitioned unless asked", c)
	}
}
