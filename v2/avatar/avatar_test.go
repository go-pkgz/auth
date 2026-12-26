package avatar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-pkgz/auth/v2/logger"
	"github.com/go-pkgz/auth/v2/token"
)

// tinyWebP is the smallest valid WebP (VP8 lossy 1x1). Used to regression-test
// that Proxy.resize accepts WebP, which Go's stdlib image package does not register
// by default — only the side-effect import of golang.org/x/image/webp in avatar.go
// makes this work.
var tinyWebP = mustDecodeBase64("UklGRiQAAABXRUJQVlA4IBgAAAAwAQCdASoBAAEAAwA0JaQAA3AA/vshDgA=")

func mustDecodeBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("test fixture: invalid base64: " + err.Error())
	}
	return b
}

func TestAvatar_Put(t *testing.T) {
	pngBytes, err := os.ReadFile("testdata/circles.png")
	require.NoError(t, err)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pic.png" {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer ts.Close()

	dir := t.TempDir()
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.NoOp}

	client := &http.Client{Timeout: time.Second}
	u := token.User{ID: "user1", Name: "user1 name", Picture: ts.URL + "/pic.png"}
	res, err := p.Put(u, client)
	assert.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/b3daa77b4c04a9551b8781d03191fe098f325e67.image", res)
	fi, err := os.Stat(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(len(pngBytes)), fi.Size())

	u.ID = "user2"
	res, err = p.Put(u, client)
	assert.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image", res)
	fi, err = os.Stat(dir + "/84/a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(len(pngBytes)), fi.Size())
}

// TestAvatar_PutRejectsNonImage proves that an attacker controlling u.Picture cannot
// poison the avatar store with HTML/SVG/text — Put falls back to an identicon and the
// stored bytes are guaranteed to be a real PNG, not the attacker payload.
func TestAvatar_PutRejectsNonImage(t *testing.T) {
	htmlPayload := []byte("<html><script>alert(document.domain)</script></html>")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png") // lying upstream
		_, _ = w.Write(htmlPayload)
	}))
	defer ts.Close()

	dir := t.TempDir()
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.Std}

	u := token.User{ID: "user1", Name: "user1 name", Picture: ts.URL + "/evil.png"}
	res, err := p.Put(u, &http.Client{Timeout: time.Second})
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/b3daa77b4c04a9551b8781d03191fe098f325e67.image", res)

	stored, err := os.ReadFile(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	require.NoError(t, err)
	assert.NotEqual(t, htmlPayload, stored, "attacker payload must not be stored")
	assert.NotContains(t, string(stored), "<script>", "attacker payload must not be reachable from the store")
	assert.True(t, bytes.HasPrefix(stored, []byte{0x89, 'P', 'N', 'G'}), "fallback content must be a real PNG (identicon)")
}

func TestAvatar_PutContent(t *testing.T) {
	pngBytes, err := os.ReadFile("testdata/circles.png")
	require.NoError(t, err)

	dir := filepath.Join(t.TempDir(), "avatars")
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.Std}
	got, err := p.PutContent("user1", bytes.NewReader(pngBytes))
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/b3daa77b4c04a9551b8781d03191fe098f325e67.image", got)
	fi, err := os.Stat(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	require.NoError(t, err)
	assert.Greater(t, fi.Size(), int64(0))

	// non-image bytes are rejected — never stored
	_, err = p.PutContent("attacker", strings.NewReader("<html><script>alert(1)</script></html>"))
	require.Error(t, err, "non-image content must be rejected at PutContent")
	assert.Contains(t, err.Error(), "not a valid image")
}

// TestAvatar_HandlerRejectsPoisonedStore proves that even if the store contains
// attacker-controlled non-image bytes (e.g. poisoned before the fix), Handler refuses
// to serve them and returns 415 with strict defense headers instead.
func TestAvatar_HandlerRejectsPoisonedStore(t *testing.T) {
	dir := t.TempDir()
	store := NewLocalFS(dir)

	// directly seed the store with an HTML payload at user1's avatar id
	htmlPayload := []byte("<html><body><script>alert(document.domain)</script></body></html>")
	_, err := store.Put("user1", bytes.NewReader(htmlPayload))
	require.NoError(t, err)

	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: store, L: logger.Std}

	req := httptest.NewRequest("GET", "/avatar/b3daa77b4c04a9551b8781d03191fe098f325e67.image", http.NoBody)
	rr := httptest.NewRecorder()
	p.Handler(rr, req)

	assert.Equal(t, http.StatusUnsupportedMediaType, rr.Code, "poisoned store bytes must be rejected at serve time")
	assert.False(t, strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html"),
		"reject response must not be text/html (got %q)", rr.Header().Get("Content-Type"))
	assert.NotContains(t, rr.Body.String(), "<script>", "attacker payload must never appear in response body")
	// defense headers on the rejection path too
	assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
	assert.Contains(t, rr.Header().Get("Content-Disposition"), "inline")
	csp := rr.Header().Get("Content-Security-Policy")
	assert.Contains(t, csp, "default-src 'none'")
	assert.Contains(t, csp, "sandbox")
}

func TestAvatar_RedactAvatarURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{in: "https://api.telegram.org/file/botSECRET/photo.jpg", want: "api.telegram.org"},
		{in: "https://x:y@example.com/path?q=1", want: "example.com"}, // #nosec G101 -- deliberate test fixture for userinfo redaction
		{in: "", want: "<unparseable>"},
		{in: "/local/path", want: "<unparseable>"},
		{in: "://malformed", want: "<unparseable>"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			assert.Equal(t, c.want, redactAvatarURL(c.in))
		})
	}
}

func TestAvatar_PutFailedLogsNoAddress(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "http://127.0.0.1:1/private/pic.jpg?sig=signed")
			w.WriteHeader(http.StatusFound)
		case "/malformed-redirect":
			w.Header().Set("Location", "http://127.0.0.1:port/private/pic.jpg?sig=signed")
			w.WriteHeader(http.StatusFound)
		case "/malformed-header":
			w.Header().Set("Location", "http://127.0.0.1:1/private/pic.jpg?sig=signed\x01")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer ts.Close()

	tests := []struct{ name, picture, reason string }{
		{"refused", "http://127.0.0.1:1/private/pic.jpg?sig=signed", "connection refused"},
		{"refused after a redirect", ts.URL + "/redirect?sig=signed", "connection refused"},
		{"malformed redirect", ts.URL + "/malformed-redirect?sig=signed", "failed to parse Location header"},
		{"malformed header", ts.URL + "/malformed-header?sig=signed", "malformed MIME header line"},
		{"malformed", "http://127.0.0.1:port/private/pic.jpg?sig=signed", "invalid port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := logger.Func(func(format string, args ...any) { fmt.Fprintf(&buf, format+"\n", args...) })
			p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(t.TempDir()), L: l}
			_, err := p.Put(token.User{ID: "user1", Name: "user1 name", Picture: tt.picture}, &http.Client{Timeout: time.Second})
			require.NoError(t, err)
			assert.Contains(t, buf.String(), "failed to fetch avatar from the orig")
			assert.Contains(t, buf.String(), tt.reason)
			for _, part := range []string{"private", "signed", "redirect?", ":port"} {
				assert.NotContains(t, buf.String(), part)
			}
		})
	}
}

func TestAvatar_WithoutURLMalformedHeader(t *testing.T) {
	// go 1.25.0 and 1.26.0 return the header line without quotes, later versions quote it
	for _, line := range []string{"Location: http://127.0.0.1:1/private/pic.jpg", `"Location: http://127.0.0.1:1/private/pic.jpg"`} {
		err := fmt.Errorf("transport connection broken: %w", textproto.ProtocolError("malformed MIME header line: "+line))
		err = fmt.Errorf("retry failed: %w", &url.Error{Op: "Get", URL: "http://127.0.0.1:1/pic.jpg", Err: err})
		require.EqualError(t, withoutURL(err), "malformed MIME header line")
	}
}

func TestAvatar_PutIdenticon(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Print("request: ", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	dir := filepath.Join(t.TempDir(), "avatars")
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.Std}
	client := &http.Client{Timeout: time.Second}

	u := token.User{ID: "user1", Name: "user1 name"}
	res, err := p.Put(u, client)
	assert.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/b3daa77b4c04a9551b8781d03191fe098f325e67.image", res)
	fi, err := os.Stat(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	assert.NoError(t, err)
	// the identicon is encoded by the standard library, so its byte count moves with the Go
	// release: this read 999 until Go 1.27 changed the encoder. This Proxy has no ResizeLimit, so
	// resize returns the body verbatim and the stored identicon keeps the generator's 300x300
	_ = fi
	assertStoredImage(t, dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", 300)

}

func TestAvatar_PutFailed(t *testing.T) {

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Print("request: ", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	dir := filepath.Join(t.TempDir(), "avatars")
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.Std}
	client := &http.Client{Timeout: time.Second}

	u := token.User{ID: "user2", Name: "user2 name", Picture: "http://127.0.0.1:22345/avater/pic"}
	res, err := p.Put(u, client)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/avatar/a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image", res)
	avatarPath := dir + "/84/a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image"
	fi, err := os.Stat(avatarPath)
	require.NoError(t, err)
	// same as above: no ResizeLimit on this Proxy, so the generator's 300x300 is what is stored
	_ = fi
	assertStoredImage(t, avatarPath, 300)
}

func TestAvatar_PutIdenticonSize(t *testing.T) {
	tbl := []struct {
		name          string
		identiconSize int
		resizeLimit   int
		side          int
		drawn         bool // stored as drawn by the generator, not resampled afterwards
	}{
		{name: "default", side: 300, drawn: true},
		{name: "set", identiconSize: 48, side: 48, drawn: true},
		{name: "below the resize limit", identiconSize: 48, resizeLimit: 120, side: 48, drawn: true},
		{name: "above the resize limit", identiconSize: 48, resizeLimit: 24, side: 24},
		{name: "smallest grid", identiconSize: 5, side: 5, drawn: true},
		{name: "too small", identiconSize: 4, side: 300, drawn: true},
		{name: "negative", identiconSize: -1, side: 300, drawn: true},
		{name: "too large", identiconSize: 4097, side: 300, drawn: true},
		{name: "square overflows", identiconSize: math.MaxInt, side: 300, drawn: true},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(t.TempDir()),
				ResizeLimit: tt.resizeLimit, IdenticonSize: tt.identiconSize, L: logger.NoOp}
			res, err := p.Put(token.User{ID: "user1", Name: "user1 name"}, &http.Client{Timeout: time.Second})
			require.NoError(t, err)

			rd, _, err := p.Store.Get(strings.TrimPrefix(res, "http://localhost:8080/avatar/"))
			require.NoError(t, err)
			defer rd.Close() //nolint:errcheck // read-only handle in a test
			img, _, err := image.Decode(rd)
			require.NoError(t, err)
			assert.Equal(t, image.Rect(0, 0, tt.side, tt.side), img.Bounds())
			assert.False(t, uniformImage(img), "the stored identicon is a single flat color")
			if tt.drawn {
				// the identicon has a background and a fill color only; anything scaled after drawing
				// blends them at the block edges, which is the blur the size option exists to avoid
				assert.Len(t, imageColors(img), 2, "the stored identicon was resampled after drawing")
			}
		})
	}
}

// imageColors returns the set of distinct colors in img
func imageColors(img image.Image) map[[4]uint32]bool {
	res := map[[4]uint32]bool{}
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA()
			res[[4]uint32{r, g, bl, a}] = true
		}
	}
	return res
}

func TestAvatar_PutCapsBodySize(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/*")
		w.WriteHeader(http.StatusOK)
		buf := make([]byte, 64<<10)
		for i := 0; i < (maxAvatarFetchSize/len(buf))+32; i++ {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	p := Proxy{RoutePath: "/avatar", URL: "http://localhost:8080", Store: NewLocalFS(dir), L: logger.NoOp}
	client := &http.Client{Timeout: 5 * time.Second}

	u := token.User{ID: "user1", Name: "huge avatar", Picture: ts.URL + "/pic.png"}
	res, err := p.Put(u, client)
	require.NoError(t, err, "Put falls back to identicon on capped fetch failure")
	assert.Contains(t, res, "/avatar/", "still returns a proxy URL via identicon fallback")
}

func TestAvatar_Routes(t *testing.T) {
	pngBytes, err := os.ReadFile("testdata/circles.png")
	require.NoError(t, err)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pic.png" {
			w.Header().Set("Content-Type", "image/jpg") // intentionally wrong upstream CT — proxy must ignore it
			w.Header().Set("Custom-Header", "xyz")
			_, wrErr := w.Write(pngBytes)
			require.NoError(t, wrErr)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer ts.Close()

	dir := t.TempDir()
	p := Proxy{RoutePath: "/avatar", Store: NewLocalFS(dir), L: logger.Std}
	client := &http.Client{Timeout: time.Second}

	u := token.User{ID: "user1", Name: "user1 name", Picture: ts.URL + "/pic.png"}
	_, err = p.Put(u, client)
	assert.NoError(t, err)

	{
		// status 400
		req, e := http.NewRequest("GET", "/123aa77b4c04a9551b8781d03191fe098f325e67.image", http.NoBody)
		require.NoError(t, e)
		rr := httptest.NewRecorder()
		handler := http.Handler(http.HandlerFunc(p.Handler))
		handler.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	}

	{
		// status 403
		req, e := http.NewRequest("GET", "../not-allowed.txt", http.NoBody)
		require.NoError(t, e)
		rr := httptest.NewRecorder()
		handler := http.Handler(http.HandlerFunc(p.Handler))
		handler.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusForbidden, rr.Code)
	}

	{ // status 200 — real PNG bytes round-trip and are served as image/png (upstream lied with image/jpg)
		req, e := http.NewRequest("GET", "/b3daa77b4c04a9551b8781d03191fe098f325e67.image", http.NoBody)
		require.NoError(t, e)
		rr := httptest.NewRecorder()
		handler := http.Handler(http.HandlerFunc(p.Handler))
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "image/png", rr.Header().Get("Content-Type"), "must sniff actual bytes, not trust upstream image/jpg")
		assert.Equal(t, strconv.Itoa(len(pngBytes)), rr.Header().Get("Content-Length"))
		assert.Equal(t, []string(nil), rr.Header()["Custom-Header"], "strip all custom headers")
		assert.NotNil(t, rr.Header()["Etag"])
		// defense headers must be present on every response
		assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
		assert.Contains(t, rr.Header().Get("Content-Disposition"), "inline")
		csp := rr.Header().Get("Content-Security-Policy")
		assert.Contains(t, csp, "default-src 'none'")
		assert.Contains(t, csp, "sandbox")

		bb := bytes.Buffer{}
		sz, e := io.Copy(&bb, rr.Body)
		assert.NoError(t, e)
		assert.Equal(t, int64(len(pngBytes)), sz)
		assert.Equal(t, pngBytes, bb.Bytes())
	}

	{
		// status 304 — client sends the same quoted ETag back, per RFC 7232
		req, e := http.NewRequest("GET", "/b3daa77b4c04a9551b8781d03191fe098f325e67.image", http.NoBody)
		require.NoError(t, e)
		id := p.Store.ID("b3daa77b4c04a9551b8781d03191fe098f325e67.image")
		req.Header.Set("If-None-Match", `"`+id+`"`)

		rr := httptest.NewRecorder()
		handler := http.Handler(http.HandlerFunc(p.Handler))
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusNotModified, rr.Code, "quoted If-None-Match matching the response ETag must 304")
		assert.Equal(t, []string{`"` + id + `"`}, rr.Header()["Etag"])
	}

	{
		// status 304 — weak validator form W/"..." also matches
		req, e := http.NewRequest("GET", "/b3daa77b4c04a9551b8781d03191fe098f325e67.image", http.NoBody)
		require.NoError(t, e)
		id := p.Store.ID("b3daa77b4c04a9551b8781d03191fe098f325e67.image")
		req.Header.Set("If-None-Match", `W/"`+id+`"`)

		rr := httptest.NewRecorder()
		handler := http.Handler(http.HandlerFunc(p.Handler))
		handler.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusNotModified, rr.Code, "weak If-None-Match must also 304")
	}
}

func TestAvatar_WithValidPictures(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/circles.png" {
			http.ServeFile(w, r, "testdata/circles.png")
			return
		}
		if r.URL.Path == "/circles.jpg" {
			http.ServeFile(w, r, "testdata/circles.jpg")
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer ts.Close()

	dir := t.TempDir()
	p := Proxy{RoutePath: "/avatar", Store: NewLocalFS(dir), L: logger.Std}
	client := &http.Client{Timeout: time.Second}

	testCases := []struct {
		name        string
		user        token.User
		imageFile   string
		contentType string
	}{
		{
			name:        "PNG Image",
			user:        token.User{ID: "user2", Name: "user2 name", Picture: ts.URL + "/circles.png"},
			imageFile:   "testdata/circles.png",
			contentType: "image/png",
		},
		{
			name:        "JPG Image",
			user:        token.User{ID: "user3", Name: "user3 name", Picture: ts.URL + "/circles.jpg"},
			imageFile:   "testdata/circles.jpg",
			contentType: "image/jpeg",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			imageURL, err := p.Put(tc.user, client)
			assert.NoError(t, err)
			t.Logf("%s URL: %s", tc.name, imageURL)

			req, err := http.NewRequest("GET", imageURL, http.NoBody)
			require.NoError(t, err)
			rr := httptest.NewRecorder()
			handler := http.Handler(http.HandlerFunc(p.Handler))
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, []string{tc.contentType}, rr.Header()["Content-Type"])

			imageData, err := os.ReadFile(tc.imageFile)
			require.NoError(t, err)
			assert.Equal(t, imageData, rr.Body.Bytes())
			assert.Equal(t, []string{fmt.Sprintf("%d", len(imageData))}, rr.Header()["Content-Length"])
		})
	}
}

func TestAvatar_resize(t *testing.T) {
	checkC := func(t *testing.T, r io.Reader, cExp []byte) {
		content, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Equal(t, cExp, content)
	}

	p := Proxy{L: logger.Std}
	// reader is nil.
	resizedR := p.resize(nil, 100)
	assert.Nil(t, resizedR)

	// non-image bytes (e.g. an attacker's HTML payload) must NEVER pass through, even
	// with limit <= 0: returning the raw bytes would let storage be poisoned with
	// arbitrary content that Handler() would later sniff and serve as text/html.
	assert.Nil(t, p.resize([]byte("some picture bin data"), -1),
		"non-image must be rejected regardless of limit (no pass-through)")
	assert.Nil(t, p.resize([]byte("invalid image content"), 100),
		"decode failure must return nil (no pass-through)")
	assert.Nil(t, p.resize([]byte("<html><script>alert(1)</script></html>"), 100),
		"HTML body must be rejected")

	cases := []struct {
		file   string
		wr, hr int
	}{
		{"testdata/circles.png", 400, 300}, // full size: 800x600 px
		{"testdata/circles.jpg", 300, 400}, // full size: 600x800 px
	}

	for _, c := range cases {
		img, err := os.ReadFile(c.file)
		require.Nil(t, err, "can't open test file %s", c.file)

		// no need for resize, avatar dimensions are smaller than resize limit.
		resizedR = p.resize(img, 800)
		assert.NotNil(t, resizedR, "file %s", c.file)
		checkC(t, resizedR, img)

		// no-resize path with limit=0 must also preserve the original bytes verbatim —
		// this matters for animated GIFs and other multi-frame formats where decoding
		// via image.Decode would consume only the first frame and truncate the rest.
		resizedR = p.resize(img, 0)
		assert.NotNil(t, resizedR, "limit=0 must return original bytes for %s", c.file)
		checkC(t, resizedR, img)

		// resizing to half of width. Check resizedR avatar format PNG.
		resizedR = p.resize(img, 400)
		assert.NotNil(t, resizedR, "file %s", c.file)

		imgRz, format, err := image.Decode(resizedR)
		assert.NoError(t, err, "file %s", c.file)
		assert.Equal(t, "png", format, "file %s", c.file)
		bounds := imgRz.Bounds()
		assert.Equal(t, c.wr, bounds.Dx(), "file %s", c.file)
		assert.Equal(t, c.hr, bounds.Dy(), "file %s", c.file)

		// dimensions alone do not prove the scale ran: a resize that dropped its Scale call still
		// encodes a correctly sized, entirely transparent PNG
		assert.False(t, uniformImage(imgRz), "file %s resized to a uniform image, the scale did not run", c.file)
	}
}

func TestAvatar_resizeKeepsOnePixelOnShortSide(t *testing.T) {
	p := Proxy{L: logger.NoOp}
	cases := []struct{ w, h, wr, hr int }{
		{1000, 1, 100, 1},
		{1, 1000, 1, 100},
	}
	for _, c := range cases {
		var src bytes.Buffer
		require.NoError(t, jpeg.Encode(&src, image.NewRGBA(image.Rect(0, 0, c.w, c.h)), nil))

		resized := p.resize(src.Bytes(), 100)
		require.NotNil(t, resized, "%dx%d", c.w, c.h)
		cfg, format, err := image.DecodeConfig(resized)
		require.NoError(t, err, "%dx%d", c.w, c.h)
		assert.Equal(t, "png", format, "%dx%d", c.w, c.h)
		assert.Equal(t, c.wr, cfg.Width, "%dx%d", c.w, c.h)
		assert.Equal(t, c.hr, cfg.Height, "%dx%d", c.w, c.h)
	}
}

func TestGenerateAvatar_DiffersPerUser(t *testing.T) {
	// the geometry assertions elsewhere accept a generator that ignores its user argument: a single
	// fixed image decodes, is png, is 300x300 and is not uniform for every caller. The byte counts
	// this replaced rejected that by accident, since different users gave different lengths. Assert
	// the pixels differ, not the encoded size, which is the thing that moved with the Go release
	one, err := GenerateAvatar("user-one")
	require.NoError(t, err)
	two, err := GenerateAvatar("user-two")
	require.NoError(t, err)

	imgOne, _, err := image.Decode(bytes.NewReader(one))
	require.NoError(t, err)
	imgTwo, _, err := image.Decode(bytes.NewReader(two))
	require.NoError(t, err)
	require.Equal(t, imgOne.Bounds(), imgTwo.Bounds(), "same geometry is the precondition for comparing pixels")

	differs := false
	b := imgOne.Bounds()
	for y := b.Min.Y; y < b.Max.Y && !differs; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if imgOne.At(x, y) != imgTwo.At(x, y) {
				differs = true
				break
			}
		}
	}
	assert.True(t, differs, "two users produced pixel-identical identicons, so the user argument is ignored")

	// and the same user twice has to be stable, or avatars churn on every login
	again, err := GenerateAvatar("user-one")
	require.NoError(t, err)
	imgAgain, _, err := image.Decode(bytes.NewReader(again))
	require.NoError(t, err)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			require.Equal(t, imgOne.At(x, y), imgAgain.At(x, y), "identicon is not stable for the same user")
		}
	}
}

// uniformImage reports whether every pixel matches the first one, which is what a resize that
// produced an empty canvas rather than a scaled picture looks like
func uniformImage(img image.Image) bool {
	b := img.Bounds()
	first := img.At(b.Min.X, b.Min.Y)
	fr, fg, fb, fa := first.RGBA()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA()
			if r != fr || g != fg || bl != fb || a != fa {
				return false
			}
		}
	}
	return true
}

// TestAvatar_resizeRejectsDecompressionBomb proves a tiny PNG that declares huge
// dimensions in its IHDR chunk is rejected via DecodeConfig (cheap, no allocation)
// before image.Decode is called. Without this check, image.Decode would allocate
// width*height*4 bytes of pixel memory and OOM the auth service on each login that
// fetches an attacker-controlled u.Picture.
//
// The product-overflow case (65535×65535 wraps int32) is also exercised: the guard
// must compute the product in int64 so 32-bit builds (GOARCH=386, 32-bit arm) cannot
// be tricked into letting the bomb through by integer wraparound.
func TestAvatar_resizeRejectsDecompressionBomb(t *testing.T) {
	cases := []struct {
		name   string
		w, h   uint32
		reason string
	}{
		{name: "huge square", w: 65535, h: 65535, reason: "well over maxAvatarPixels; also overflows int32 product"},
		{name: "non-square overflow", w: 70000, h: 70000, reason: "still overflows int32 product on 32-bit builds"},
		{name: "thin huge area", w: 1 << 24, h: 1 << 24, reason: "product fits int64 but exceeds maxAvatarPixels by orders of magnitude"},
	}
	p := Proxy{L: logger.Std}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bomb := makeBombPNG(c.w, c.h)
			require.Less(t, len(bomb), 100, "bomb must be small compressed — that is the threat model")
			assert.Nil(t, p.resize(bomb, 100), "limit>0: %s", c.reason)
			assert.Nil(t, p.resize(bomb, 0), "limit=0: %s", c.reason)
		})
	}
}

// makeBombPNG constructs a PNG header with an IHDR chunk declaring the given
// width/height but no IDAT body. image.DecodeConfig returns those dimensions
// without allocating pixel memory; image.Decode on the same bytes would either
// fail or attempt to allocate w*h*4 bytes.
func makeBombPNG(width, height uint32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})

	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8  // bit depth
	ihdr[9] = 2  // RGB color type
	ihdr[10] = 0 // compression
	ihdr[11] = 0 // filter
	ihdr[12] = 0 // interlace

	_ = binary.Write(&buf, binary.BigEndian, uint32(13)) // chunk length
	buf.WriteString("IHDR")
	buf.Write(ihdr)

	crcInput := append([]byte("IHDR"), ihdr...)
	_ = binary.Write(&buf, binary.BigEndian, crc32.ChecksumIEEE(crcInput))
	return buf.Bytes()
}

// makeProgressiveJPEG returns a gray 16x16 jpeg with scans that add nothing: one end-of-band run covers all the blocks
func makeProgressiveJPEG(scans int) []byte {
	var buf bytes.Buffer
	segment := func(marker byte, data ...byte) {
		buf.Write([]byte{0xff, marker, byte((len(data) + 2) >> 8), byte(len(data) + 2)})
		buf.Write(data)
	}
	buf.Write([]byte{0xff, 0xd8})
	segment(0xdb, append([]byte{0}, bytes.Repeat([]byte{1}, 64)...)...)
	segment(0xc2, 8, 0, 16, 0, 16, 1, 1, 0x11, 0)
	segment(0xc4, append(append([]byte{0x10, 1}, make([]byte, 15)...), 0xe0)...) // bit 0 starts a run, 14 more bits have its length
	for range scans {
		segment(0xda, 1, 1, 0, 1, 63, 0x10)
		buf.Write([]byte{0x7f, 0xff, 0x00})
	}
	buf.Write([]byte{0xff, 0xd9})
	return buf.Bytes()
}

func TestAvatar_resizeRefusesJPEGWithManyScans(t *testing.T) {
	p := Proxy{L: logger.Std}
	assert.NotNil(t, p.resize(makeProgressiveJPEG(32), 8))
	assert.Nil(t, p.resize(makeProgressiveJPEG(33), 8))
	assert.NotNil(t, p.resize(makeProgressiveJPEG(33), 16), "saved as it is, without decoding")
}

func TestAvatar_resizeRefusesLongSide(t *testing.T) {
	p := Proxy{L: logger.Std}
	tests := []struct {
		w, h, limit int
		refused     bool
	}{
		{w: 1, h: 65535, limit: 100},
		{w: 65535, h: 1, limit: 100},
		{w: 1, h: 65536, limit: 100, refused: true},
		{w: 65536, h: 1, limit: 100, refused: true},
		{w: 1, h: 65536, limit: 0},
		{w: 1, h: 65536, limit: 65536},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%dx%d limit %d", tt.w, tt.h, tt.limit), func(t *testing.T) {
			var src bytes.Buffer
			require.NoError(t, png.Encode(&src, image.NewGray(image.Rect(0, 0, tt.w, tt.h))))
			assert.Equal(t, tt.refused, p.resize(src.Bytes(), tt.limit) == nil)
		})
	}
}

// an empty first frame passed the checks of the canvas size and caused a division by zero
func TestAvatar_resizeRefusesEmptyGIFFrame(t *testing.T) {
	p := Proxy{L: logger.Std}
	for _, frame := range []string{"\x01\x00\x00\x00", "\x00\x00\x01\x00", "\x00\x00\x00\x00"} {
		t.Run(fmt.Sprintf("%x", frame), func(t *testing.T) {
			body := []byte("GIF89a\x10\x00\x10\x00\x80\x00\x00" + "\x00\x00\x00\xff\xff\xff" +
				"\x2c\x00\x00\x00\x00" + frame + "\x00" + "\x02\x01\x2c\x00" + "\x3b")
			img, _, err := image.Decode(bytes.NewReader(body))
			require.NoError(t, err)
			require.True(t, img.Bounds().Empty())
			assert.Nil(t, p.resize(body, 8))
			assert.NotNil(t, p.resize(body, 16), "saved as it is, without decoding")
		})
	}
}

func TestJPEGScans(t *testing.T) {
	var encoded bytes.Buffer
	img := image.NewGray(image.Rect(0, 0, 16, 16))
	for i := range img.Pix {
		img.Pix[i] = byte(i * i * 37)
	}
	require.NoError(t, jpeg.Encode(&encoded, img, &jpeg.Options{Quality: 100}))
	require.Contains(t, encoded.String(), "\xff\x00", "the data has a stuffed byte")

	const soi, sos, eoi = "\xff\xd8", "\xff\xda\x00\x02", "\xff\xd9"
	tests := []struct {
		name, data string
		scans      int
	}{
		{name: "standard library encoder", data: encoded.String(), scans: 1},
		{name: "progressive", data: string(makeProgressiveJPEG(42)), scans: 42},
		{name: "markers in a comment", data: soi + "\xff\xfe\x00\x08" + "\xff\xda\xff\xda\xff\xd9" + sos + eoi, scans: 1},
		{name: "scans after the end of the image", data: soi + sos + eoi + sos + sos, scans: 1},
		{name: "stuffed byte in a scan", data: soi + sos + "\x5a\xff\x00" + sos + eoi, scans: 2},
		{name: "restart marker in a scan", data: soi + sos + "\x5a\xff\xd0\x34" + sos + eoi, scans: 2},
		{name: "fill bytes before a marker", data: soi + sos + "\x5a\xff\xff" + sos + eoi, scans: 2},
		{name: "extraneous bytes between segments", data: soi + "\x01\x02" + sos + eoi, scans: 1},
		{name: "segment length below two", data: soi + "\xff\xda\x00\x00" + sos + sos + eoi, scans: 1},
		{name: "segment length past the end", data: soi + "\xff\xda\xff\xff" + sos + eoi, scans: 1},
		{name: "cut in the segment length", data: soi + "\xff\xda\x00", scans: 1},
		{name: "start of the image only", data: soi},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.scans, jpegScans([]byte(tt.data)))
		})
	}
}

// TestAvatar_resizeAcceptsWebP regression-checks Discord-style WebP avatars. Go's
// stdlib image package only registers PNG/JPEG/GIF decoders; without the side-effect
// import of golang.org/x/image/webp in avatar.go, image.DecodeConfig would fail on
// WebP and Discord users would silently get an identicon instead of their real avatar.
func TestAvatar_resizeAcceptsWebP(t *testing.T) {
	p := Proxy{L: logger.Std}
	got := p.resize(tinyWebP, 0)
	require.NotNil(t, got, "WebP avatar must be accepted by resize when limit=0")
	out, err := io.ReadAll(got)
	require.NoError(t, err)
	assert.Equal(t, tinyWebP, out, "no-resize path must return WebP bytes verbatim")

	// safeImgContentType must also agree
	ct, err := safeImgContentType(tinyWebP)
	require.NoError(t, err)
	assert.Equal(t, "image/webp", ct)
}

// TestEtagMatches covers the If-None-Match parsing per RFC 7232 — quoted, weak,
// comma-separated, and wildcard forms. The handler previously compared against
// an unquoted etag while browsers send the quoted form, so 304 short-circuits
// never fired.
func TestEtagMatches(t *testing.T) {
	const etag = `"abc123"`
	tbl := []struct {
		header string
		want   bool
	}{
		{etag, true},                // exact match — what browsers send
		{`W/"abc123"`, true},        // weak validator
		{`"other", "abc123"`, true}, // comma-separated, second matches
		{` "abc123" `, true},        // leading/trailing whitespace
		{`*`, true},                 // wildcard matches anything
		{`"abc"`, false},            // different etag
		{`"abc123x"`, false},        // substring shouldn't match
		{``, false},                 // empty
		{`abc123`, false},           // unquoted — invalid per RFC, must not match
	}
	for _, tt := range tbl {
		t.Run(tt.header, func(t *testing.T) {
			assert.Equal(t, tt.want, etagMatches(tt.header, etag))
		})
	}
}

func TestAvatar_GetGravatarURL(t *testing.T) {
	tbl := []struct {
		email string
		err   error
		url   string
	}{
		{"eefretsoul@gmail.com", nil, "https://www.gravatar.com/avatar/c82739de14cf64affaf30856ca95b851"},
		{"umputun-xyz@example.com", fmt.Errorf("404 Not Found"), ""},
	}

	for i, tt := range tbl {
		t.Run("test-"+strconv.Itoa(i), func(t *testing.T) {
			url, err := GetGravatarURL(tt.email)
			if tt.err != nil {
				assert.EqualError(t, err, tt.err.Error())
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.url, url)
		})
	}
}

// the gravatar check ends with its context, so a login whose deadline passed doesn't wait on gravatar
func TestGetGravatarURLContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st := time.Now()
	_, err := GetGravatarURLContext(ctx, "user@example.com")
	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(st), time.Second)
}

func TestAvatar_Retry(t *testing.T) {
	i := 0
	err := retry(5, time.Millisecond, 0, func() error {
		if i == 3 {
			return nil
		}
		i++
		return fmt.Errorf("err")
	})
	assert.NoError(t, err)
	assert.Equal(t, 3, i)

	synctest.Test(t, func(t *testing.T) {
		calls := 0
		st := time.Now()
		err := retry(5, 50*time.Millisecond, 0, func() error {
			calls++
			return fmt.Errorf("err")
		})
		assert.Error(t, err)
		assert.Equal(t, 5, calls)
		assert.Equal(t, 200*time.Millisecond, time.Since(st), "a wait between the calls, none after the last")

		calls = 0
		st = time.Now()
		err = retry(5, 100*time.Millisecond, 250*time.Millisecond, func() error {
			calls++
			return fmt.Errorf("err")
		})
		assert.Error(t, err)
		assert.Equal(t, 3, calls, "no wait that would end past the budget")
		assert.Equal(t, 200*time.Millisecond, time.Since(st))
	})
}

// a picture server that fails at once and then stalls makes Put fall back to an identicon within the client's
// timeout, not within a timeout for each attempt
func TestAvatar_PutStalledRetryWithinTimeout(t *testing.T) {
	var reqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqs.Add(1) == 1 { // the first attempt fails at once
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		<-r.Context().Done() // the next one stalls until the client gives up
	}))
	defer srv.Close()

	p := Proxy{Store: NewNoOp(), RoutePath: "/avatar", L: logger.NoOp}
	st := time.Now()
	_, err := p.Put(token.User{ID: "user1", Picture: srv.URL + "/pic.png"}, &http.Client{Timeout: 2 * time.Second})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, reqs.Load(), int32(2), "the failed attempt was retried")
	// a second attempt with a timeout of its own would end after the 1s wait plus 2s
	assert.Less(t, time.Since(st), 2800*time.Millisecond, "the attempts share the timeout")
}

// a picture server that fails at once makes Put fall back to an identicon within the client's timeout
func TestAvatar_PutFallsBackWithinTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close()) // nothing listens there, every fetch fails at once

	p := Proxy{Store: NewNoOp(), RoutePath: "/avatar", L: logger.NoOp}
	st := time.Now()
	_, err = p.Put(token.User{ID: "user1", Picture: "http://" + addr + "/pic.png"}, &http.Client{Timeout: 1500 * time.Millisecond})
	require.NoError(t, err)
	// without the timeout there are five attempts with 1s between them. TestAvatar_Retry checks the exact times
	assert.Less(t, time.Since(st), 3*time.Second, "the retries stay within the timeout")
}

// assertStoredImage checks the file holds a square image of the expected side, which is what an
// avatar store owes its caller. Byte counts belong to whichever encoder the Go release ships.
func assertStoredImage(t *testing.T, path string, side int) {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // test-controlled path
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck // read-only handle in a test
	img, _, err := image.Decode(f)
	require.NoError(t, err, "%s has to be a decodable image", path)
	assert.Equal(t, image.Rect(0, 0, side, side), img.Bounds(), "%s has the wrong dimensions", path)
	// dimensions alone would pass for a blank canvas, and a generator that stopped drawing still
	// produces one of exactly the right size. The byte-count assertions this replaced caught that
	// by accident; this catches it on purpose
	assert.False(t, uniformImage(img), "%s is a single flat color, so nothing was drawn into it", path)
}
