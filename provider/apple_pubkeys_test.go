package provider

import (
	"context"
	"crypto/rsa"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplePublicKey_Fetch(t *testing.T) {
	ts := prepareAppleKeysTestServer(t)
	defer ts.Close()

	// valid response checking
	ctx := context.Background()
	set, err := fetchAppleJWK(ctx, ts.URL+"/keys")
	assert.NoError(t, err)
	assert.Len(t, set, 3)

	// check service response error
	_, err = fetchAppleJWK(ctx, ts.URL+"/error")
	assert.Error(t, err)

	ctx, cancelFunc := context.WithTimeout(ctx, time.Second*2)
	defer cancelFunc()
	_, err = fetchAppleJWK(ctx, ts.URL+"/no-answer")
	assert.Error(t, err)
}

func TestParseAppleJWK(t *testing.T) {
	signKey, jwk := createTestSignKeyPairs(t)
	keys, err := parseAppleJWK([]byte(`{"keys":[{"kid":"YuyXoY","n":"AQ","e":"Aw"},` + jwk + `]}`))
	require.NoError(t, err)
	key, err := keys.get("112233")
	require.NoError(t, err)
	assert.Equal(t, signKey.N, key.N)
	assert.Equal(t, signKey.E, key.E)
	key, err = keys.get("YuyXoY")
	require.NoError(t, err)
	assert.Equal(t, 3, key.E)

	keys, err = parseAppleJWK([]byte(`{"keys":[]}`))
	require.NoError(t, err)
	assert.Empty(t, keys)

	_, err = parseAppleJWK([]byte(`{"keys":[{"n":"invalid-value","e":"invalid-value"}]}`))
	assert.ErrorContains(t, err, "failed to decode Apple public key modulus (n)")

	_, err = parseAppleJWK([]byte(`{"keys":[{"n":"AQ","e":"invalid-value"}]}`))
	assert.ErrorContains(t, err, "failed to decode Apple public key exponent (e)")

	_, err = parseAppleJWK([]byte(`{invalid-json}`))
	assert.Error(t, err)
}

func TestParseAppleJWKRejectsPartialSet(t *testing.T) {
	_, jwk := createTestSignKeyPairs(t)
	keys, err := parseAppleJWK([]byte(`{"keys":[` + jwk + `,{"kid":"bad","n":"!","e":"AQAB"}]}`))
	require.ErrorContains(t, err, "failed to decode Apple public key modulus (n)")
	assert.Empty(t, keys)
}

func TestAppleKeySet_Get(t *testing.T) {
	keys := appleKeySet{}
	_, err := keys.get("some-kid")
	assert.EqualError(t, err, "failed to get key in appleKeySet, key set is nil or empty")

	want := &rsa.PublicKey{}
	keys["86D88Kf"] = want
	key, err := keys.get("86D88Kf")
	require.NoError(t, err)
	assert.Same(t, want, key)

	_, err = keys.get("not-found-kid")
	assert.EqualError(t, err, "key with ID not-found-kid not found")
}

func prepareAppleKeysTestServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[MOCK APPLE KEYS SERVER] request %s %s %+v", r.Method, r.URL, r.Header)
		switch {
		case strings.HasPrefix(r.URL.Path, "/keys"):

			testKeys := `{
					"keys": [
					{
					  "kty": "RSA",
					  "kid": "86D88Kf",
					  "use": "sig",
					  "alg": "RS256",
					  "n": "iGaLqP6y-SJCCBq5Hv6pGDbG_SQ11MNjH7rWHcCFYz4hGwHC4lcSurTlV8u3avoVNM8jXevG1Iu1SY11qInqUvjJur--hghr1b56OPJu6H1iKulSxGjEIyDP6c5BdE1uwprYyr4IO9th8fOwCPygjLFrh44XEGbDIFeImwvBAGOhmMB2AD1n1KviyNsH0bEB7phQtiLk-ILjv1bORSRl8AK677-1T8isGfHKXGZ_ZGtStDe7Lu0Ihp8zoUt59kx2o9uWpROkzF56ypresiIl4WprClRCjz8x6cPZXU2qNWhu71TQvUFwvIvbkE1oYaJMb0jcOTmBRZA2QuYw-zHLwQ",
					  "e": "AQAB"
					},
					{
					  "kty": "RSA",
					  "kid": "eXaunmL",
					  "use": "sig",
					  "alg": "RS256",
					  "n": "4dGQ7bQK8LgILOdLsYzfZjkEAoQeVC_aqyc8GC6RX7dq_KvRAQAWPvkam8VQv4GK5T4ogklEKEvj5ISBamdDNq1n52TpxQwI2EqxSk7I9fKPKhRt4F8-2yETlYvye-2s6NeWJim0KBtOVrk0gWvEDgd6WOqJl_yt5WBISvILNyVg1qAAM8JeX6dRPosahRVDjA52G2X-Tip84wqwyRpUlq2ybzcLh3zyhCitBOebiRWDQfG26EH9lTlJhll-p_Dg8vAXxJLIJ4SNLcqgFeZe4OfHLgdzMvxXZJnPp_VgmkcpUdRotazKZumj6dBPcXI_XID4Z4Z3OM1KrZPJNdUhxw",
					  "e": "AQAB"
					},
					{
					  "kty": "RSA",
					  "kid": "YuyXoY",
					  "use": "sig",
					  "alg": "RS256",
					  "n": "1JiU4l3YCeT4o0gVmxGTEK1IXR-Ghdg5Bzka12tzmtdCxU00ChH66aV-4HRBjF1t95IsaeHeDFRgmF0lJbTDTqa6_VZo2hc0zTiUAsGLacN6slePvDcR1IMucQGtPP5tGhIbU-HKabsKOFdD4VQ5PCXifjpN9R-1qOR571BxCAl4u1kUUIePAAJcBcqGRFSI_I1j_jbN3gflK_8ZNmgnPrXA0kZXzj1I7ZHgekGbZoxmDrzYm2zmja1MsE5A_JX7itBYnlR41LOtvLRCNtw7K3EFlbfB6hkPL-Swk5XNGbWZdTROmaTNzJhV-lWT0gGm6V1qWAK2qOZoIDa_3Ud0Gw",
					  "e": "AQAB"
					}
				  ]
				}`
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, err := w.Write([]byte(testKeys))
			assert.NoError(t, err)
		case strings.HasPrefix(r.URL.Path, "/error"):
			_, err := w.Write([]byte("test error"))
			assert.NoError(t, err)
		case strings.HasPrefix(r.URL.Path, "/no-answer"):
			<-r.Context().Done()
		default:
			// errorf not fatalf: FailNow is only valid on the test goroutine
			t.Errorf("unexpected oauth request %s %s", r.Method, r.URL)
		}
	}))
}
