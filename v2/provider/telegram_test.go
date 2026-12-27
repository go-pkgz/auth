package provider

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-pkgz/auth/v2/avatar"
	"github.com/go-pkgz/auth/v2/logger"
	authtoken "github.com/go-pkgz/auth/v2/token"
)

// same across all tests
var botInfoFunc = func(ctx context.Context) (*botInfo, error) {
	return &botInfo{Username: "my_auth_bot"}, nil
}

// tinyPNG is the smallest valid PNG (1x1 transparent). Tests that exercise the
// avatar.Proxy.PutContent path need bytes that pass image.Decode; raw "png-bytes"
// would be rejected by Proxy.resize after the content-type-spoof XSS fix.
var tinyPNG = mustDecodeBase64(
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")

func mustDecodeBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("test fixture: invalid base64: " + err.Error())
	}
	return b
}

func TestTgLoginHandlerErrors(t *testing.T) {
	tg := TelegramHandler{Telegram: NewTelegramAPI("test", http.DefaultClient)}

	r := httptest.NewRequest("GET", "/login?site=remark", nil)
	w := httptest.NewRecorder()
	tg.LoginHandler(w, r)
	assert.Equal(t, http.StatusInternalServerError, w.Code, "request should fail")

	var resp = struct {
		Error string `json:"error"`
	}{}

	err := json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)
	assert.Equal(t, "failed to process login request", resp.Error)
}

func TestTelegramUnconfirmedRequest(t *testing.T) {
	m := &TelegramAPIMock{
		GetUpdatesFunc: func(ctx context.Context) (*telegramUpdate, error) {
			return &telegramUpdate{}, nil
		},
		BotInfoFunc: botInfoFunc,
	}

	tg, cleanup := setupHandler(t, m)
	defer cleanup()

	// get token
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusOK, w.Code, "request should succeed")

	var resp = struct {
		Token string `json:"token"`
		Bot   string `json:"bot"`
	}{}

	err := json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)

	assert.Equal(t, "my_auth_bot", resp.Bot)
	token := resp.Token

	// make sure we get error without first confirming auth request
	r = httptest.NewRequest("GET", fmt.Sprintf("/?token=%s", token), nil)
	w = httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusNotFound, w.Code, "response code should be 404")
	assert.Equal(t, `{"error":"request is not verified yet"}`+"\n", w.Body.String())

	time.Sleep(tgAuthRequestLifetime)

	// confirm auth request expired
	r = httptest.NewRequest("GET", fmt.Sprintf("/?token=%s", token), nil)
	w = httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusNotFound, w.Code, "response code should be 404")
	assert.Equal(t, `{"error":"request expired"}`+"\n", w.Body.String())
}

func TestTelegramConfirmedRequest(t *testing.T) {
	var servedToken string
	// is set when token becomes used,
	// no sync is required because only a single goroutine in TelegramHandler.Run() reads and writes it
	var tokenAlreadyUsed bool

	// a channel, not a WaitGroup: cleanup waits for Run to return, so this gate has to honor ctx
	tokenReady := make(chan struct{})

	m := &TelegramAPIMock{
		GetUpdatesFunc: func(ctx context.Context) (*telegramUpdate, error) {
			select {
			case <-tokenReady:
			case <-ctx.Done():
				return nil, ctx.Err()
			}

			if tokenAlreadyUsed || t.Failed() {
				return nil, fmt.Errorf("token %s has been already used", servedToken)
			}

			var upd telegramUpdate
			resp := fmt.Sprintf(getUpdatesResp, servedToken)
			err := json.Unmarshal([]byte(resp), &upd)
			if err != nil {
				t.Fatal(err)
			}

			// token is served only once
			tokenAlreadyUsed = true

			return &upd, nil
		},
		SendFunc: func(ctx context.Context, id int, text string) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			assert.Equal(t, 313131313, id)
			assert.Equal(t, "success", text)
			return nil
		},
		BotInfoFunc: botInfoFunc,
	}

	avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tinyPNG)
	}))
	defer avatarSrv.Close()
	m.AvatarFunc = func(ctx context.Context, userID int) (string, error) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}
		assert.Equal(t, 313131313, userID)
		return avatarSrv.URL + "/file/botSECRET-TOKEN/photo.jpg", nil
	}

	tg, cleanup := setupHandler(t, m)
	defer cleanup()

	// get token
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusOK, w.Code, "request should succeed")

	var resp = struct {
		Token string `json:"token"`
		Bot   string `json:"bot"`
	}{}

	err := json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)
	assert.Equal(t, "my_auth_bot", resp.Bot)
	assert.NotEmpty(t, resp.Token)

	servedToken = resp.Token
	close(tokenReady)

	// check the token confirmation
	assert.Eventually(t, func() bool {
		r = httptest.NewRequest("GET", fmt.Sprintf("/?token=%s", resp.Token), nil)
		w = httptest.NewRecorder()
		tg.LoginHandler(w, r)
		return w.Code == http.StatusOK
	}, apiPollInterval*10, apiPollInterval, "response code should be 200")

	info := struct {
		Name    string `name:"name"`
		ID      string `id:"id"`
		Picture string `json:"picture"`
	}{}
	err = json.NewDecoder(w.Body).Decode(&info)
	assert.NoError(t, err)

	assert.Equal(t, "Joe", info.Name)
	assert.Contains(t, info.ID, "telegram_")
	assert.Equal(t, "http://example.com/ava12345.png", info.Picture)

	// test request has been invalidated
	r = httptest.NewRequest("GET", fmt.Sprintf("/?token=%s", resp.Token), nil)
	w = httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusNotFound, w.Code, "request should get revoked")
	assert.Equal(t, `{"error":"request is not found"}`+"\n", w.Body.String())
}

func TestRedactBotURLInErr(t *testing.T) {
	tests := []struct {
		name string
		in   error
		want string
	}{
		{name: "nil error", in: nil, want: ""},
		{name: "error without bot pattern is unchanged", in: fmt.Errorf("plain error"), want: "plain error"},
		{name: "bot token in URL is redacted", in: fmt.Errorf(`Get "https://api.telegram.org/file/bot1234567:SECRET-TOK_EN-x/photo.jpg": dial tcp`),
			want: `Get "https://api.telegram.org/file/bot<redacted>/photo.jpg": dial tcp`},
		{name: "wrapped error with bot pattern is redacted",
			in:   fmt.Errorf("wrap: %w", fmt.Errorf(`Get "https://api.telegram.org/bot1234:abc-def_99/getMe": context deadline`)),
			want: `wrap: Get "https://api.telegram.org/bot<redacted>/getMe": context deadline`},
		{name: "non-path bot identifiers (botFather, botanic) are not over-redacted",
			in:   fmt.Errorf("user @botFather mentioned in chat about botanic gardens"),
			want: `user @botFather mentioned in chat about botanic gardens`},
		{name: "bot id without trailing slash is not redacted (anchored regex requires path boundaries)",
			in:   fmt.Errorf(`reference to bot1234:abc-def_99 in narrative text`),
			want: `reference to bot1234:abc-def_99 in narrative text`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redactBotURLInErr(tt.in)
			if tt.in == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.want, got.Error())
		})
	}
}

func TestSaveTelegramAvatar_TransportErrorDoesNotLeakBotToken(t *testing.T) {
	const botToken = "1234567:SECRET-bot-token-do-not-log"
	var logBuf strings.Builder
	captureLog := logger.Func(func(format string, args ...any) {
		fmt.Fprintf(&logBuf, format, args...)
	})

	th := &TelegramHandler{
		AvatarSaver: &mockAvatarSaver{},
		L:           captureLog,
	}
	got := th.saveTelegramAvatar(context.Background(), "user1",
		"https://api.telegram.invalid/file/bot"+botToken+"/photo.jpg")
	assert.Equal(t, "", got)
	assert.NotContains(t, logBuf.String(), botToken,
		"bot token must not appear in log even when http.Client.Do returns an error containing the URL")
}

func TestSaveTelegramAvatar_BotTokenNeverLogged(t *testing.T) {
	const botToken = "1234567:SECRET-bot-token-do-not-log"
	var logBuf strings.Builder
	captureLog := logger.Func(func(format string, args ...any) {
		fmt.Fprintf(&logBuf, format, args...)
	})

	avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("png"))
	}))
	defer avatarSrv.Close()

	t.Run("returns proxy URL via PutContent and does not leak bot token", func(t *testing.T) {
		logBuf.Reset()
		th := &TelegramHandler{
			AvatarSaver: &mockAvatarSaver{},
			L:           captureLog,
		}
		got := th.saveTelegramAvatar(context.Background(), "user1",
			avatarSrv.URL+"/file/bot"+botToken+"/photo.jpg")
		assert.Equal(t, "http://example.com/ava12345.png", got)
		assert.NotContains(t, logBuf.String(), botToken, "bot token must never appear in logs")
	})

	t.Run("returns empty when saver lacks PutContent and warns operator", func(t *testing.T) {
		logBuf.Reset()
		th := &TelegramHandler{
			AvatarSaver: legacyAvatarSaver{},
			L:           captureLog,
		}
		got := th.saveTelegramAvatar(context.Background(), "user1",
			avatarSrv.URL+"/file/bot"+botToken+"/photo.jpg")
		assert.Equal(t, "", got, "Picture must be empty rather than carry bot URL")
		assert.NotContains(t, logBuf.String(), botToken, "bot token must never appear in logs")
		assert.Contains(t, logBuf.String(), "telegram avatar dropped")
	})

	t.Run("empty avatar URL returns empty without fetch attempt", func(t *testing.T) {
		logBuf.Reset()
		th := &TelegramHandler{AvatarSaver: &mockAvatarSaver{}, L: captureLog}
		got := th.saveTelegramAvatar(context.Background(), "user1", "")
		assert.Equal(t, "", got)
	})

	t.Run("non-200 status from Telegram file API returns empty", func(t *testing.T) {
		logBuf.Reset()
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "expired file_id", http.StatusNotFound)
		}))
		defer failSrv.Close()

		th := &TelegramHandler{AvatarSaver: &mockAvatarSaver{}, L: captureLog}
		got := th.saveTelegramAvatar(context.Background(), "user1",
			failSrv.URL+"/file/bot"+botToken+"/photo.jpg")
		assert.Equal(t, "", got)
		assert.Contains(t, logBuf.String(), "telegram avatar fetch returned status 404")
		assert.NotContains(t, logBuf.String(), botToken, "bot token must never appear in logs")
	})

	t.Run("PutContent error returns empty and warns operator", func(t *testing.T) {
		logBuf.Reset()
		th := &TelegramHandler{
			AvatarSaver: &failingAvatarSaver{},
			L:           captureLog,
		}
		got := th.saveTelegramAvatar(context.Background(), "user1",
			avatarSrv.URL+"/file/bot"+botToken+"/photo.jpg")
		assert.Equal(t, "", got)
		assert.Contains(t, logBuf.String(), "telegram avatar save failed")
		assert.NotContains(t, logBuf.String(), botToken, "bot token must never appear in logs")
	})

	t.Run("oversized body is rejected and warns operator", func(t *testing.T) {
		logBuf.Reset()
		bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			buf := make([]byte, 64<<10)
			for i := 0; i < (maxTelegramAvatarSize/len(buf))+32; i++ {
				if _, err := w.Write(buf); err != nil {
					return
				}
			}
		}))
		defer bigSrv.Close()

		th := &TelegramHandler{AvatarSaver: &mockAvatarSaver{}, L: captureLog}
		got := th.saveTelegramAvatar(context.Background(), "user1",
			bigSrv.URL+"/file/bot"+botToken+"/photo.jpg")
		assert.Equal(t, "", got)
		assert.Contains(t, logBuf.String(), "telegram avatar dropped: body exceeds")
		assert.NotContains(t, logBuf.String(), botToken, "bot token must never appear in logs")
	})
}

type legacyAvatarSaver struct{}

func (legacyAvatarSaver) Put(authtoken.User, *http.Client) (string, error) { return "", nil }

// failingAvatarSaver implements both Put and PutContent but its PutContent
// returns an error -- exercises the saver-side failure branch in
// saveTelegramAvatar without going through a real avatar.Proxy.
type failingAvatarSaver struct{}

func (failingAvatarSaver) Put(authtoken.User, *http.Client) (string, error) { return "", nil }
func (failingAvatarSaver) PutContent(string, io.Reader) (string, error) {
	return "", fmt.Errorf("disk full")
}

func TestSaveTelegramAvatar_TypedNilAvatarSaverDoesNotPanic(t *testing.T) {
	avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tinyPNG)
	}))
	defer avatarSrv.Close()

	var nilProxy *avatar.Proxy
	th := &TelegramHandler{AvatarSaver: nilProxy, L: logger.NoOp}
	got := th.saveTelegramAvatar(context.Background(), "user1", avatarSrv.URL+"/file/botSECRET/photo.jpg")
	assert.Equal(t, "", got, "typed-nil AvatarSaver must short-circuit before fetch + PutContent")
}

func TestTelegramLoginHandler_DoesNotOverwriteSavedAvatar(t *testing.T) {
	dir := t.TempDir()
	store := avatar.NewLocalFS(dir)
	proxy := &avatar.Proxy{
		Store:     store,
		URL:       "http://127.0.0.1:1",
		RoutePath: "/avatar",
		L:         logger.NoOp,
	}

	avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tinyPNG)
	}))
	defer avatarSrv.Close()

	const tok = "registered-token"
	th := &TelegramHandler{
		ProviderName: "telegram",
		Telegram: &TelegramAPIMock{
			AvatarFunc: func(context.Context, int) (string, error) {
				return avatarSrv.URL + "/file/botSECRET/photo.jpg", nil
			},
			SendFunc:    func(context.Context, int, string) error { return nil },
			BotInfoFunc: botInfoFunc,
		},
		AvatarSaver: proxy,
		L:           logger.NoOp,
		SuccessMsg:  "ok",
	}
	th.requests.data = map[string]tgAuthRequest{
		tok: {expires: time.Now().Add(time.Hour)},
	}

	updates := &wideUpdate{}
	require.NoError(t, json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tok), updates))
	th.processUpdates(context.Background(), updates)

	got := th.requests.data[tok]
	require.NotNil(t, got.user, "request must be confirmed")
	pictureFromUpdate := got.user.Picture
	require.NotEmpty(t, pictureFromUpdate, "telegram path must populate Picture via PutContent")
	require.True(t, strings.HasPrefix(pictureFromUpdate, "http://127.0.0.1:1/avatar/"),
		"Picture should point at proxy URL, got: %s", pictureFromUpdate)

	jwtSvc := authtoken.NewService(authtoken.Opts{
		SecretReader: authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }),
	})
	th.TokenService = jwtSvc
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/login?token="+tok, http.NoBody)
	require.NoError(t, err)
	th.LoginHandler(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), pictureFromUpdate, "Picture must round-trip unchanged from saveTelegramAvatar")
}

// TestTelegramProcessUpdates_BotTokenNeverInUserPicture is the regression-style
// property test the user asked for: drives the full update-processing flow with
// a TelegramAPI mock that hands back a URL containing a bot-token-like marker,
// then asserts (a) the marker never lands in authRequest.user.Picture and
// (b) the marker never appears in any captured log line.
func TestTelegramProcessUpdates_BotTokenNeverInUserPicture(t *testing.T) {
	const botToken = "secret-bot-token-marker"
	var logBuf strings.Builder
	var logMu sync.Mutex
	captureLog := logger.Func(func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(&logBuf, format+"\n", args...)
	})

	avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("png"))
	}))
	defer avatarSrv.Close()

	m := &TelegramAPIMock{
		AvatarFunc: func(context.Context, int) (string, error) {
			return avatarSrv.URL + "/file/bot" + botToken + "/photo.jpg", nil
		},
		SendFunc:    func(context.Context, int, string) error { return nil },
		BotInfoFunc: botInfoFunc,
	}

	const tok = "registered-token"
	th := &TelegramHandler{
		ProviderName: "telegram",
		Telegram:     m,
		AvatarSaver:  &mockAvatarSaver{},
		L:            captureLog,
		SuccessMsg:   "ok",
	}
	th.requests.data = map[string]tgAuthRequest{
		tok: {expires: time.Now().Add(time.Hour)},
	}

	updates := &wideUpdate{}
	err := json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tok), updates)
	require.NoError(t, err)

	th.processUpdates(context.Background(), updates)

	got := th.requests.data[tok]
	require.NotNil(t, got.user, "auth request should have been confirmed")
	assert.NotContains(t, got.user.Picture, botToken, "User.Picture must not carry the bot token")

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	assert.NotContains(t, logged, botToken, "no log line must contain the bot token")
}

func TestTelegramProcessUpdates_RequestOutcome(t *testing.T) {
	tbl := []struct {
		name      string
		expires   time.Duration
		avatarErr error
		confirmed bool
		sent      string
	}{
		{name: "live request", expires: time.Hour, confirmed: true, sent: "ok"},
		{name: "avatar lookup fails", expires: time.Hour, avatarErr: errors.New("getUserProfilePhotos failed"),
			confirmed: true, sent: "ok"},
		{name: "expired request", expires: -time.Minute, confirmed: false, sent: "failed"},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var sent []string
			m := &TelegramAPIMock{
				AvatarFunc: func(context.Context, int) (string, error) {
					if tt.avatarErr != nil {
						return "", tt.avatarErr
					}
					return "", nil
				},
				SendFunc: func(_ context.Context, _ int, msg string) error {
					sent = append(sent, msg)
					return nil
				},
			}

			const tok = "registered-token"
			th := &TelegramHandler{ProviderName: "telegram", Telegram: m, L: logger.NoOp, SuccessMsg: "ok", ErrorMsg: "failed"}
			th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(tt.expires)}}

			updates := &wideUpdate{}
			require.NoError(t, json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tok), updates))
			th.processUpdates(context.Background(), updates)

			assert.Equal(t, []string{tt.sent}, sent)
			got := th.requests.data[tok]
			if !tt.confirmed {
				assert.Nil(t, got.user)
				return
			}
			require.NotNil(t, got.user)
			assert.Equal(t, "Joe", got.user.Name)
			assert.Empty(t, got.user.Picture)
		})
	}
}

func TestTelegramProcessUpdates_IgnoreToken(t *testing.T) {
	var sent []string
	m := &TelegramAPIMock{
		AvatarFunc: func(context.Context, int) (string, error) { return "", nil },
		SendFunc: func(_ context.Context, _ int, msg string) error {
			sent = append(sent, msg)
			return nil
		},
	}
	th := &TelegramHandler{ProviderName: "telegram", Telegram: m, L: logger.NoOp, SuccessMsg: "ok", ErrorMsg: "failed",
		IgnoreToken: func(token string) bool { return token == "subscription" }}
	th.requests.data = map[string]tgAuthRequest{"login": {expires: time.Now().Add(time.Hour)}}

	for _, tt := range []struct {
		token string
		sent  []string
	}{{"subscription", nil}, {"login", []string{"ok"}}, {"unknown", []string{"failed"}}} {
		sent = nil
		updates := &wideUpdate{}
		require.NoError(t, json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tt.token), updates))
		th.processUpdates(context.Background(), updates)
		assert.Equal(t, tt.sent, sent, tt.token)
	}
	assert.NotNil(t, th.requests.data["login"].user)
}

// a second /start for the same token is being processed while the browser uses the token up
func TestTelegramProcessUpdates_UsedTokenNotRestored(t *testing.T) {
	const tok = "registered-token"
	var th *TelegramHandler
	login := func() int {
		w := httptest.NewRecorder()
		th.LoginHandler(w, httptest.NewRequest("GET", "/?token="+tok, http.NoBody))
		return w.Code
	}
	starts := 0
	var sent []string
	m := &TelegramAPIMock{
		AvatarFunc: func(context.Context, int) (string, error) {
			if starts++; starts == 2 {
				assert.Equal(t, http.StatusOK, login(), "confirmed by the first message")
			}
			return "", nil
		},
		SendFunc: func(_ context.Context, _ int, msg string) error {
			sent = append(sent, msg)
			return nil
		},
	}
	th = &TelegramHandler{ProviderName: "telegram", Telegram: m, L: logger.NoOp, SuccessMsg: "ok", ErrorMsg: "failed",
		TokenService: authtoken.NewService(authtoken.Opts{
			SecretReader: authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }), TokenDuration: time.Hour}),
	}
	th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour)}}

	updates := &wideUpdate{}
	require.NoError(t, json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tok), updates))
	th.processUpdates(t.Context(), updates)
	th.processUpdates(t.Context(), updates)

	assert.Equal(t, []string{"ok", "ok"}, sent)
	assert.Equal(t, http.StatusNotFound, login(), "a token logs in once")
}

// waitingAvatarSaver holds every Put until all of them have started
type waitingAvatarSaver struct{ started *sync.WaitGroup }

func (s waitingAvatarSaver) Put(authtoken.User, *http.Client) (string, error) {
	s.started.Done()
	s.started.Wait()
	return "", nil
}

func TestTelegramLoginHandler_SimultaneousCalls(t *testing.T) {
	const tok = "confirmed-token"
	var started, finished sync.WaitGroup
	started.Add(2)
	th := &TelegramHandler{ProviderName: "telegram", L: logger.NoOp, AvatarSaver: waitingAvatarSaver{&started},
		TokenService: authtoken.NewService(authtoken.Opts{
			SecretReader: authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }), TokenDuration: time.Hour,
			ClaimsUpd: authtoken.ClaimsUpdFunc(func(claims authtoken.Claims) authtoken.Claims {
				claims.User.SetStrAttr("key", "value") // writes to the map the calls share
				return claims
			})}),
	}
	th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour),
		user: &authtoken.User{ID: "telegram_1", Name: "user", Attributes: map[string]any{"chat_id": "1"}}},
	}

	codes := make([]int, 2)
	for i := range codes {
		finished.Go(func() {
			w := httptest.NewRecorder()
			th.LoginHandler(w, httptest.NewRequest("GET", "/?token="+tok, http.NoBody))
			codes[i] = w.Code
		})
	}
	finished.Wait()
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusNotFound}, codes, "one of the calls signs in")
}

func TestTelegramLoginHandler_RequireCode(t *testing.T) {
	const tok = "registered-token"
	setup := func(t *testing.T) (start func() (code string), login func(code string) (status int, body string)) {
		var sent string
		th := &TelegramHandler{ProviderName: "telegram", L: logger.NoOp, SuccessMsg: "your code:", RequireCode: true,
			TokenService: authtoken.NewService(authtoken.Opts{
				SecretReader: authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }), TokenDuration: time.Hour}),
			Telegram: &TelegramAPIMock{
				AvatarFunc: func(context.Context, int) (string, error) { return "", nil },
				SendFunc:   func(_ context.Context, _ int, msg string) error { sent = msg; return nil },
			},
		}
		th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour)}}
		start = func() string {
			sent = ""
			require.NoError(t, th.ProcessUpdate(t.Context(), fmt.Sprintf(getUpdatesResp, tok)))
			require.Regexp(t, `^your code:\n\d{6}$`, sent)
			return strings.TrimPrefix(sent, "your code:\n")
		}
		login = func(code string) (int, string) {
			w := httptest.NewRecorder()
			th.LoginHandler(w, httptest.NewRequest("GET", "/?"+url.Values{"token": {tok}, "code": {code}}.Encode(), http.NoBody))
			return w.Code, w.Body.String()
		}
		return start, login
	}

	t.Run("signs in with the code only", func(t *testing.T) {
		start, login := setup(t)
		status, _ := login("")
		assert.Equal(t, http.StatusNotFound, status, "not confirmed yet")
		code := start()
		var body string
		for range 10 {
			status, body = login("")
			assert.Equal(t, http.StatusForbidden, status)
			assert.Contains(t, body, "code is required")
		}
		status, body = login(code + "0")
		assert.Equal(t, http.StatusForbidden, status)
		assert.Contains(t, body, "wrong code")
		status, body = login(code)
		assert.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, `"name":"Joe"`)
		status, _ = login(code)
		assert.Equal(t, http.StatusNotFound, status, "a token logs in once")
	})

	t.Run("wrong codes end the request", func(t *testing.T) {
		start, login := setup(t)
		code := start()
		wrong := func() {
			status, body := login("wrong")
			assert.Equal(t, http.StatusForbidden, status)
			assert.Contains(t, body, "wrong code")
		}
		for range 4 {
			wrong()
		}
		assert.Equal(t, code, start(), "a second message has the same code and keeps the count")
		wrong()
		status, _ := login(code)
		assert.Equal(t, http.StatusNotFound, status, "the fifth wrong code ends the request")
	})
}

func TestTelegramProcessUpdates_RequireCode(t *testing.T) {
	const tok = "registered-token"
	setup := func(api TelegramAPI) (th *TelegramHandler, logged *strings.Builder) {
		logged = &strings.Builder{}
		th = &TelegramHandler{ProviderName: "telegram", SuccessMsg: "your code:", ErrorMsg: "try again", RequireCode: true, Telegram: api,
			L: logger.Func(func(format string, args ...any) { fmt.Fprintf(logged, format+"\n", args...) })}
		th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour)}}
		return th, logged
	}

	t.Run("the code of a failed message is not in the log", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/sendMessage") {
				return nil, errors.New("connection reset")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":{}}`))}, nil
		})}
		th, logged := setup(NewTelegramAPI("123:abc", client))
		require.NoError(t, th.ProcessUpdate(t.Context(), fmt.Sprintf(getUpdatesResp, tok)))
		code := th.requests.data[tok].code
		require.Len(t, code, 6)
		assert.Contains(t, logged.String(), "failed to notify telegram peer")
		assert.Contains(t, logged.String(), "connection reset")
		assert.NotContains(t, logged.String(), code)
	})

	t.Run("another user gets another code", func(t *testing.T) {
		var sent []string
		th, _ := setup(&TelegramAPIMock{
			AvatarFunc: func(context.Context, int) (string, error) { return "", nil },
			SendFunc:   func(_ context.Context, _ int, msg string) error { sent = append(sent, msg); return nil },
		})
		th.requests.data[tok] = tgAuthRequest{expires: time.Now().Add(time.Hour), code: "first",
			user: &authtoken.User{ID: "telegram_other"}}
		require.NoError(t, th.ProcessUpdate(t.Context(), fmt.Sprintf(getUpdatesResp, tok)))
		require.Len(t, sent, 1)
		assert.Regexp(t, `^your code:\n\d{6}$`, sent[0])
		assert.Equal(t, sent[0], "your code:\n"+th.requests.data[tok].code)
		assert.Equal(t, "telegram_"+authtoken.HashID(sha1.New(), "313131313"), th.requests.data[tok].user.ID)
	})

	for name, end := range map[string]func(data map[string]tgAuthRequest){
		"used":    func(data map[string]tgAuthRequest) { delete(data, tok) },
		"expired": func(data map[string]tgAuthRequest) { data[tok] = tgAuthRequest{expires: time.Now().Add(-time.Second)} },
	} {
		t.Run("no code for a request that ended meanwhile, "+name, func(t *testing.T) {
			var th *TelegramHandler
			var sent []string
			th, _ = setup(&TelegramAPIMock{
				AvatarFunc: func(context.Context, int) (string, error) {
					th.requests.Lock()
					defer th.requests.Unlock()
					end(th.requests.data)
					return "", nil
				},
				SendFunc: func(_ context.Context, _ int, msg string) error { sent = append(sent, msg); return nil },
			})
			require.NoError(t, th.ProcessUpdate(t.Context(), fmt.Sprintf(getUpdatesResp, tok)))
			assert.Equal(t, []string{"try again"}, sent)
			assert.Empty(t, th.requests.data[tok].code)
		})
	}
}

func TestTelegramLoginHandler_RetryAfterFailedSet(t *testing.T) {
	const tok = "confirmed-token"
	fail := true
	th := &TelegramHandler{ProviderName: "telegram", L: logger.NoOp,
		TokenService: authtoken.NewService(authtoken.Opts{TokenDuration: time.Hour,
			SecretReader: authtoken.SecretFunc(func(string) (string, error) {
				if fail {
					return "", errors.New("no secret")
				}
				return "secret", nil
			})}),
	}
	th.requests.data = map[string]tgAuthRequest{
		tok: {expires: time.Now().Add(time.Hour), user: &authtoken.User{ID: "telegram_1", Name: "user"}},
	}
	login := func() int {
		w := httptest.NewRecorder()
		th.LoginHandler(w, httptest.NewRequest("GET", "/?token="+tok, http.NoBody))
		return w.Code
	}
	assert.Equal(t, http.StatusInternalServerError, login())
	fail = false
	assert.Equal(t, http.StatusOK, login(), "the token is not used up by a failed call")
	assert.Equal(t, http.StatusNotFound, login())
}

// regression: attributes set by ClaimsUpd in a refused login got into the token of the next one
func TestTelegramLoginHandler_RetryWithoutAttributesOfFailedLogin(t *testing.T) {
	const tok = "confirmed-token"
	th := &TelegramHandler{ProviderName: "telegram", L: t, AvatarSaver: &mockAvatarSaver{},
		TokenService: authtoken.NewService(authtoken.Opts{
			SecretReader:   authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }),
			AudienceReader: authtoken.AudienceFunc(func() ([]string, error) { return []string{"site1"}, nil }),
			ClaimsUpd: authtoken.ClaimsUpdFunc(func(claims authtoken.Claims) authtoken.Claims {
				if len(claims.Audience) == 1 && claims.Audience[0] == "site1" {
					claims.User.SetStrAttr("site1_role", "reader")
					return claims
				}
				claims.User.SetStrAttr("other_role", "editor")
				return claims
			}),
		}),
	}
	user := &authtoken.User{ID: "telegram_1", Name: "user"}
	user.SetStrAttr("chat_id", "42")
	th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour), user: user}}

	w := httptest.NewRecorder()
	th.LoginHandler(w, httptest.NewRequest("GET", "/?site=site2&token="+tok, http.NoBody))
	require.Equal(t, http.StatusInternalServerError, w.Code)

	w = httptest.NewRecorder()
	th.LoginHandler(w, httptest.NewRequest("GET", "/?site=site1&token="+tok, http.NoBody))
	require.Equal(t, http.StatusOK, w.Code)
	require.NotEmpty(t, w.Result().Cookies())
	claims, err := th.TokenService.Parse(w.Result().Cookies()[0].Value)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"chat_id": "42", "site1_role": "reader"}, claims.User.Attributes)
}

// regression: login error branches logged the request url with a token that still works, and with the code
func TestTelegramLoginHandler_ErrorsKeepTokenOutOfLog(t *testing.T) {
	const tok = "confirmed-token"
	tbl := []struct {
		name      string
		avatarErr error
		secretErr error
		body      string
	}{
		{name: "avatar save failed", avatarErr: errors.New("avatar save error"), body: "failed to save avatar to proxy"},
		{name: "set token failed", secretErr: errors.New("no secret"), body: "failed to set token"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var logged strings.Builder
			th := &TelegramHandler{ProviderName: "telegram", RequireCode: true, AvatarSaver: mockAvatarSaverVerif{err: tt.avatarErr},
				L: logger.Func(func(format string, args ...any) { fmt.Fprintf(&logged, format+"\n", args...) }),
				TokenService: authtoken.NewService(authtoken.Opts{TokenDuration: time.Hour,
					SecretReader: authtoken.SecretFunc(func(string) (string, error) { return "secret", tt.secretErr })}),
			}
			th.requests.data = map[string]tgAuthRequest{
				tok: {code: "123456", expires: time.Now().Add(time.Hour), user: &authtoken.User{ID: "telegram_1", Name: "user"}},
			}
			w := httptest.NewRecorder()
			th.LoginHandler(w, httptest.NewRequest("GET", "/?code=123456&token="+tok, http.NoBody))
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Contains(t, logged.String(), tt.body)
			assert.NotContains(t, logged.String(), tok)
			assert.NotContains(t, logged.String(), "123456")
		})
	}
}

func TestTelegramHandler_WithoutLogger(t *testing.T) {
	// regression: a handler built without a logger panicked on the first failure it logged
	t.Run("failed poll in Run", func(t *testing.T) {
		origPoll := apiPollInterval
		t.Cleanup(func() { apiPollInterval = origPoll })
		apiPollInterval = time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		polls := 0
		th := &TelegramHandler{ProviderName: "telegram", Telegram: &TelegramAPIMock{
			BotInfoFunc: botInfoFunc,
			GetUpdatesFunc: func(context.Context) (*telegramUpdate, error) {
				if polls++; polls == 2 {
					cancel()
				}
				return nil, errors.New("telegram api unavailable")
			},
		}}
		require.NotPanics(t, func() { assert.ErrorIs(t, th.Run(ctx), context.Canceled) })
		assert.GreaterOrEqual(t, polls, 2, "polling goes on after a failed poll")
	})

	t.Run("failed answer in ProcessUpdate", func(t *testing.T) {
		th := &TelegramHandler{ProviderName: "telegram", Telegram: &TelegramAPIMock{
			SendFunc: func(context.Context, int, string) error { return errors.New("telegram api unavailable") },
		}}
		require.NotPanics(t, func() {
			assert.NoError(t, th.ProcessUpdate(context.Background(), fmt.Sprintf(getUpdatesResp, "unknown")))
		})
		assert.Len(t, th.Telegram.(*TelegramAPIMock).SendCalls(), 1)
	})
}

func TestTelegramProcessUpdates_ChatIDAttribute(t *testing.T) {
	tests := []struct {
		name     string
		attr     string
		wantAttr bool
	}{
		{name: "empty key leaves the chat id out", attr: ""},
		{name: "set key stores the chat id", attr: "telegram_chat_id", wantAttr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			avatarSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(tinyPNG)
			}))
			defer avatarSrv.Close()
			m := &TelegramAPIMock{
				AvatarFunc:  func(context.Context, int) (string, error) { return avatarSrv.URL + "/file/botX/photo.jpg", nil },
				SendFunc:    func(context.Context, int, string) error { return nil },
				BotInfoFunc: botInfoFunc,
			}

			jwtSvc := authtoken.NewService(authtoken.Opts{
				SecretReader:   authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }),
				TokenDuration:  time.Hour,
				CookieDuration: time.Hour * 24,
			})
			const tok = "registered-token"
			th := &TelegramHandler{
				ProviderName:    "telegram",
				ChatIDAttribute: tt.attr,
				Telegram:        m,
				TokenService:    jwtSvc,
				AvatarSaver:     &mockAvatarSaver{},
				L:               t,
				SuccessMsg:      "ok",
			}
			th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour)}}

			updates := &wideUpdate{}
			require.NoError(t, json.Unmarshal(fmt.Appendf(nil, getUpdatesResp, tok), updates))
			th.processUpdates(context.Background(), updates)

			w := httptest.NewRecorder()
			th.LoginHandler(w, httptest.NewRequest("GET", "/?token="+tok, http.NoBody))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			var resp authtoken.User
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Contains(t, resp.ID, "telegram_", "id stays hashed")
			assert.NotContains(t, resp.ID, "313131313", "id must not carry the raw chat id")

			// the attribute must reach the JWT the app reads back, not only the login response
			r := httptest.NewRequest("GET", "/", http.NoBody)
			for _, c := range w.Result().Cookies() {
				r.AddCookie(c)
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == "XSRF-TOKEN" {
					r.Header.Set("X-XSRF-TOKEN", c.Value)
				}
			}
			claims, _, err := jwtSvc.Get(r)
			require.NoError(t, err)
			require.NotNil(t, claims.User)

			if !tt.wantAttr {
				assert.Empty(t, resp.Attributes, "no attributes expected in the login response")
				assert.Empty(t, claims.User.Attributes, "no attributes expected in the token")
				return
			}
			assert.Equal(t, "313131313", resp.StrAttr(tt.attr))
			assert.Equal(t, "313131313", claims.User.StrAttr(tt.attr))
		})
	}
}

// the chat ID of TelegramAPI's GetUpdates result goes into its Send as it is, as callers of the interface do
func TestTelegramAPI_UpdateChatIDFeedsSend(t *testing.T) {
	var sentTo int
	var api TelegramAPI = &TelegramAPIMock{
		GetUpdatesFunc: func(context.Context) (*telegramUpdate, error) {
			upd := &telegramUpdate{}
			err := json.Unmarshal([]byte(`{"result":[{"update_id":1,"message":{"chat":{"id":313131313}}}]}`), upd)
			return upd, err
		},
		SendFunc: func(_ context.Context, id int, _ string) error { sentTo = id; return nil },
	}
	upd, err := api.GetUpdates(context.Background())
	require.NoError(t, err)
	require.NoError(t, api.Send(context.Background(), upd.Result[0].Message.Chat.ID, "ok"))
	assert.Equal(t, 313131313, sentTo)
}

// a chat ID wider than 32 bits is decoded, answered and stored whole, also on a 32-bit platform
func TestTelegramProcessUpdates_WideChatID(t *testing.T) {
	const chatID = "9007199254740001"
	var mu sync.Mutex
	var sentTo, photosOf []string
	api, cleanup := prepareTgAPI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(r.URL.Path, "sendMessage"):
			sentTo = append(sentTo, r.URL.Query().Get("chat_id"))
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
		case strings.Contains(r.URL.Path, "getUserProfilePhotos"):
			photosOf = append(photosOf, r.URL.Query().Get("user_id"))
			_, _ = w.Write([]byte(`{"ok":true,"result":{"photos":[]}}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
		}
	})
	defer cleanup()

	const tok = "registered-token"
	th := &TelegramHandler{ProviderName: "telegram", ChatIDAttribute: "telegram_chat_id", Telegram: api, L: logger.NoOp,
		SuccessMsg: "ok"}
	th.requests.data = map[string]tgAuthRequest{tok: {expires: time.Now().Add(time.Hour)}}
	require.NoError(t, th.ProcessUpdate(context.Background(),
		`{"result":[{"update_id":1,"message":{"chat":{"id":`+chatID+`,"first_name":"Joe","type":"private"},"text":"/start `+tok+`"}}]}`))

	mu.Lock()
	assert.Equal(t, []string{chatID}, sentTo)
	assert.Equal(t, []string{chatID}, photosOf)
	mu.Unlock()
	user, err := th.checkToken(tok)
	require.NoError(t, err)
	assert.Equal(t, chatID, user.StrAttr("telegram_chat_id"))
	assert.Equal(t, "telegram_"+authtoken.HashID(sha1.New(), chatID), user.ID)
}

// without Run, concurrent logins ask Telegram for the bot name once, and a failed lookup is tried again
func TestTelegramLoginHandler_BotNameLookup(t *testing.T) {
	var calls atomic.Int32
	failFirst := true
	m := &TelegramAPIMock{BotInfoFunc: func(context.Context) (*botInfo, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond) // keep the lookup in flight while the other logins arrive
		if failFirst {
			failFirst = false
			return nil, errors.New("telegram is down")
		}
		return &botInfo{Username: "my_auth_bot"}, nil
	}}
	tg := &TelegramHandler{ProviderName: "telegram", L: logger.NoOp, Telegram: m}
	require.NoError(t, tg.ProcessUpdate(context.Background(), `{"result":[]}`))

	login := func() (int, string) {
		w := httptest.NewRecorder()
		tg.LoginHandler(w, httptest.NewRequest("GET", "/", http.NoBody))
		var resp struct {
			Bot string `json:"bot"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp.Bot
	}

	code, _ := login()
	require.Equal(t, http.StatusInternalServerError, code, "the failed lookup fails the login")

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			code, bot := login()
			assert.Equal(t, http.StatusOK, code)
			assert.Equal(t, "my_auth_bot", bot)
		})
	}
	wg.Wait()
	assert.Equal(t, int32(2), calls.Load(), "one failed lookup, then one for all the concurrent logins")
}

func TestTelegram_LoginRemovesExpiredRequests(t *testing.T) {
	origCleanup := expiredCleanupInterval
	t.Cleanup(func() { expiredCleanupInterval = origCleanup })
	expiredCleanupInterval = time.Hour

	tg := &TelegramHandler{ProviderName: "telegram", L: t}
	require.NoError(t, tg.ProcessUpdate(context.Background(), `{"result":[]}`)) // the last update, it cleans up too
	require.NoError(t, tg.addToken("expired", time.Now().Add(-time.Minute)))
	require.NoError(t, tg.addToken("active", time.Now().Add(time.Minute)))
	assert.Len(t, tg.requests.data, 2, "no cleanup before the interval is over")

	tg.requests.cleaned = time.Now().Add(-time.Hour)
	require.NoError(t, tg.addToken("new", time.Now().Add(-time.Minute)))
	assert.Len(t, tg.requests.data, 2)
	assert.NotContains(t, tg.requests.data, "expired")

	require.NoError(t, tg.addToken("another", time.Now().Add(time.Minute)))
	assert.Len(t, tg.requests.data, 3, "the next cleanup waits for the interval too")
}

// a Run that fails to get the bot info doesn't keep ProcessUpdate refusing updates
func TestTelegramRunFailedBotInfo(t *testing.T) {
	m := &TelegramAPIMock{BotInfoFunc: func(context.Context) (*botInfo, error) { return nil, errors.New("telegram is down") }}
	tg := &TelegramHandler{ProviderName: "telegram", L: logger.NoOp, Telegram: m}
	require.EqualError(t, tg.Run(context.Background()), "failed to fetch bot info: telegram is down")
	assert.NoError(t, tg.ProcessUpdate(context.Background(), `{"result":[]}`))
}

func TestTelegramLogout(t *testing.T) {
	m := &TelegramAPIMock{
		GetUpdatesFunc: func(ctx context.Context) (*telegramUpdate, error) {
			return &telegramUpdate{}, nil
		},
		BotInfoFunc: botInfoFunc,
	}

	tg, cleanup := setupHandler(t, m)
	defer cleanup()

	// same TestVerifyHandler_Logout
	handler := http.HandlerFunc(tg.LogoutHandler)
	rr := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/logout", http.NoBody)
	assert.NoError(t, err)
	handler.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, 2, len(rr.Header()["Set-Cookie"]))

	request := &http.Request{Header: http.Header{"Cookie": rr.Header()["Set-Cookie"]}}
	c, err := request.Cookie("JWT")
	assert.NoError(t, err)
	assert.Equal(t, time.Time{}, c.Expires)

	c, err = request.Cookie("XSRF-TOKEN")
	assert.NoError(t, err)
	assert.Equal(t, time.Time{}, c.Expires)
}

func TestTelegramHandler_Name(t *testing.T) {
	tg := &TelegramHandler{ProviderName: "test telegram"}
	assert.Equal(t, "test telegram", tg.Name())
	assert.Equal(t, "test telegram", tg.String())
}

func TestTelegram_ProcessUpdateFlow(t *testing.T) {
	m := &TelegramAPIMock{
		GetUpdatesFunc: func(ctx context.Context) (*telegramUpdate, error) {
			return &telegramUpdate{}, nil
		},
		SendFunc: func(ctx context.Context, id int, text string) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			assert.Equal(t, 313131313, id)
			return nil
		},
		AvatarFunc: func(ctx context.Context, userID int) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			default:
			}
			assert.Equal(t, 313131313, userID)
			return "http://t.me/avatar.png", nil
		},
		BotInfoFunc: botInfoFunc,
	}

	tg := &TelegramHandler{
		ProviderName: "telegram",
		ErrorMsg:     "error",
		SuccessMsg:   "success",

		L: t,
		TokenService: authtoken.NewService(authtoken.Opts{
			SecretReader:   authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }),
			TokenDuration:  time.Hour,
			CookieDuration: time.Hour * 24 * 31,
		}),
		AvatarSaver: &mockAvatarSaver{},
		Telegram:    m,
	}
	// we can't call addToken unless requests.data initialized either in Run or ProcessUpdate
	assert.EqualError(t, tg.ProcessUpdate(context.Background(), ""), "failed to decode provided telegram update: unexpected end of JSON input")

	assert.NoError(t, tg.addToken("token", time.Now().Add(time.Minute)))
	assert.NoError(t, tg.addToken("expired token", time.Now().Add(-time.Minute)))
	assert.Len(t, tg.requests.data, 2)
	_, err := tg.checkToken("token")
	assert.Error(t, err)
	assert.NoError(t, tg.ProcessUpdate(context.Background(), fmt.Sprintf(getUpdatesResp, "token")))
	assert.Len(t, tg.requests.data, 1, "expired token was cleaned up")
	tgUser, err := tg.checkToken("token")
	assert.NoError(t, err)
	assert.NotNil(t, tgUser)
	assert.Equal(t, "Joe", tgUser.Name)
	assert.Len(t, tg.requests.data, 1)

	assert.NoError(t, tg.addToken("expired token", time.Now().Add(-time.Minute)))
	assert.Len(t, tg.requests.data, 2)
	assert.EqualError(t, tg.ProcessUpdate(context.Background(), ""), "failed to decode provided telegram update: unexpected end of JSON input")
	assert.Len(t, tg.requests.data, 1, "expired token should be cleaned up despite the error")

	// verify that get token will return bot name
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	tg.LoginHandler(w, r)

	assert.Equal(t, http.StatusOK, w.Code, "request should succeed")

	var resp = struct {
		Token string `json:"token"`
		Bot   string `json:"bot"`
	}{}

	err = json.Unmarshal(w.Body.Bytes(), &resp)
	assert.NoError(t, err)
	assert.Equal(t, "my_auth_bot", resp.Bot)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		_ = tg.Run(ctx)
		close(runDone)
	}()
	assert.Eventually(t, func() bool {
		return tg.ProcessUpdate(ctx, "").Error() == "Run goroutine should not be used with ProcessUpdate"
	}, time.Millisecond*100, time.Millisecond*10, "ProcessUpdate should not work same time as Run")
	cancel()
	<-runDone
}

func TestTelegram_GetUpdatesErrorKeepsPolling(t *testing.T) {
	var calls atomic.Int32
	m := &TelegramAPIMock{
		GetUpdatesFunc: func(context.Context) (*telegramUpdate, error) {
			calls.Add(1)
			return nil, errors.New("telegram api unavailable")
		},
		BotInfoFunc: botInfoFunc,
	}

	_, cleanup := setupHandler(t, m)
	t.Cleanup(cleanup)
	require.Eventually(t, func() bool { return calls.Load() >= 2 }, 5*time.Second, time.Millisecond,
		"polling stopped after a GetUpdates error")
}

func TestTelegram_TokenVerification(t *testing.T) {
	m := &TelegramAPIMock{
		GetUpdatesFunc: func(ctx context.Context) (*telegramUpdate, error) {
			return &telegramUpdate{}, nil
		},
		BotInfoFunc: botInfoFunc,
	}

	tg, cleanup := setupHandler(t, m)
	cleanup() // we don't need tg.Run goroutine
	assert.NotNil(t, tg)
	tg.requests.data = make(map[string]tgAuthRequest) // usually done in Run()
	err := tg.addToken("token", time.Now().Add(time.Minute))
	assert.NoError(t, err)
	assert.Len(t, tg.requests.data, 1)

	// wrong token
	tgID, err := tg.checkToken("unknown token")
	assert.Empty(t, tgID)
	assert.EqualError(t, err, "request is not found")

	// right token, not verified yet
	tgID, err = tg.checkToken("token")
	assert.Empty(t, tgID)
	assert.EqualError(t, err, "request is not verified yet")

	// confirm request
	_, ok := tg.requests.confirm("token", &authtoken.User{Name: "telegram user name"}, "")
	require.True(t, ok)

	// successful check
	tgID, err = tg.checkToken("token")
	assert.NoError(t, err)
	assert.Equal(t, &authtoken.User{Name: "telegram user name"}, tgID)

	// expired token
	err = tg.addToken("expired token", time.Now().Add(-time.Minute))
	assert.NoError(t, err)
	tgID, err = tg.checkToken("expired token")
	assert.Empty(t, tgID)
	assert.EqualError(t, err, "request expired")
	assert.Len(t, tg.requests.data, 1)

	// expired token, cleaned up by the cleanup
	// package var: left short, later tests get a cleanup ticker that deletes their requests
	origCleanup := expiredCleanupInterval
	t.Cleanup(func() { expiredCleanupInterval = origCleanup })
	expiredCleanupInterval = time.Millisecond * 10
	tg, cleanup = setupHandler(t, m)
	defer cleanup()
	err = tg.addToken("expiring token", time.Now().Add(200*time.Millisecond))
	require.NoError(t, err)
	tg.requests.RLock()
	assert.Len(t, tg.requests.data, 1)
	tg.requests.RUnlock()
	require.Eventually(t, func() bool {
		tg.requests.RLock()
		defer tg.requests.RUnlock()
		return len(tg.requests.data) == 0
	}, 2*time.Second, time.Millisecond, "expired token not cleaned up")
}

func setupHandler(t *testing.T, m TelegramAPI) (tg *TelegramHandler, cleanup func()) {
	origPoll, origLifetime := apiPollInterval, tgAuthRequestLifetime
	t.Cleanup(func() { apiPollInterval, tgAuthRequestLifetime = origPoll, origLifetime })
	apiPollInterval = time.Millisecond * 10
	tgAuthRequestLifetime = time.Millisecond * 100

	tg = &TelegramHandler{
		ProviderName: "telegram",
		ErrorMsg:     "error",
		SuccessMsg:   "success",

		L: t,
		TokenService: authtoken.NewService(authtoken.Opts{
			SecretReader:   authtoken.SecretFunc(func(string) (string, error) { return "secret", nil }),
			TokenDuration:  time.Hour,
			CookieDuration: time.Hour * 24 * 31,
		}),
		AvatarSaver: &mockAvatarSaver{},
		Telegram:    m,
	}

	assert.Equal(t, "telegram", tg.Name())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := tg.Run(ctx); err != context.Canceled {
			t.Errorf("Unexpected error: %v", err)
		}
	}()
	// cleanup waits for Run to return, so a caller may touch tg.requests after it
	cleanup = func() {
		cancel()
		<-done
	}
	t.Cleanup(cleanup) // the wait below can end the test before the caller gets it

	// Run installs the map after BotInfo returns, and wipes any token added before that
	require.Eventually(t, func() bool {
		tg.requests.RLock()
		defer tg.requests.RUnlock()
		return tg.requests.data != nil
	}, time.Second, time.Millisecond, "Run did not initialize")

	return tg, cleanup
}

const getUpdatesResp = `{
   "ok": true,
   "result": [
      {
         "update_id": 1000,
         "message": {
            "message_id": 4,
            "from": {
               "id": 313131313,
               "is_bot": false,
               "first_name": "Joe",
               "username": "joe123",
               "language_code": "en"
            },
            "chat": {
               "id": 313131313,
               "first_name": "Joe",
               "username": "joe123",
               "type": "private"
            },
            "date": 1601665548,
            "text": "/start %s",
            "entities": [
               {
                  "offset": 0,
                  "length": 6,
                  "type": "bot_command"
               }
            ]
         }
      }
   ]
}`

func TestTgAPI_GetUpdates(t *testing.T) {
	first := true
	tg, cleanup := prepareTgAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if first {
			assert.Equal(t, "", r.URL.Query().Get("offset"))
			first = false
		} else {
			assert.Equal(t, "1001", r.URL.Query().Get("offset"))
		}
		_, _ = fmt.Fprintf(w, getUpdatesResp, "token")
	})
	defer cleanup()

	// send request with no offset
	upd, err := tg.GetUpdates(context.Background())
	assert.NoError(t, err)

	assert.Len(t, upd.Result, 1)

	assert.Equal(t, 1001, tg.updateOffset)
	assert.Equal(t, "/start token", upd.Result[len(upd.Result)-1].Message.Text)

	// send request with offset
	_, err = tg.GetUpdates(context.Background())
	assert.NoError(t, err)
}

func TestTelegramAPI_UpdateOffset(t *testing.T) {
	for _, tt := range []struct {
		name   string
		wide   bool
		chatID int64
	}{
		{name: "public API", chatID: 313131313},
		{name: "handler polling", wide: true, chatID: 9007199254740001},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body, wantOffset string
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, wantOffset, r.URL.Query().Get("offset"))
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			api := NewTelegramAPI("test", client)
			th := TelegramHandler{Telegram: api}
			poll := func() (*wideUpdate, error) {
				if tt.wide {
					return th.getUpdates(t.Context())
				}
				updates, err := api.GetUpdates(t.Context())
				if err != nil {
					return nil, err
				}
				return updates.wide(), nil
			}

			body = fmt.Sprintf(`{"result":[{"update_id":9,"message":{"chat":{"id":%d}}},{"update_id":12},{"update_id":12},{"update_id":10}]}`, tt.chatID)
			updates, err := poll()
			require.NoError(t, err)
			require.Len(t, updates.Result, 4)
			assert.Equal(t, tt.chatID, updates.Result[0].Message.Chat.ID)

			wantOffset = "13"
			body = `{"result":[]}`
			_, err = poll()
			require.NoError(t, err)

			// a partially decoded batch must not advance the offset
			body = `{"result":[{"update_id":14},{"update_id":"bad"}]}`
			_, err = poll()
			require.Error(t, err)

			body = `{"result":[{"update_id":9}]}`
			_, err = poll()
			require.NoError(t, err)

			body = `{"result":[{"update_id":13}]}`
			_, err = poll()
			require.NoError(t, err)

			wantOffset = "14"
			_, err = poll()
			require.NoError(t, err)
		})
	}
}

const sendMessageResp = `{
   "ok": true,
   "result": {
      "message_id": 100,
      "from": {
         "id": 666666666,
         "is_bot": true,
         "first_name": "Test auth bot",
         "username": "TestAuthBot"
      },
      "chat": {
         "id": 313131313,
         "first_name": "Joe",
         "username": "joe123",
         "type": "private"
      },
      "date": 1602430546,
      "text": "123"
   }
}`

func TestTgAPI_Send(t *testing.T) {
	for _, msg := range []string{"hello there", "Welcome to Tom & Jerry's site + more, 100% ok? a=b #1"} {
		t.Run(msg, func(t *testing.T) {
			tg, cleanup := prepareTgAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "123", r.URL.Query().Get("chat_id"))
				assert.Equal(t, msg, r.URL.Query().Get("text"))
				_, _ = w.Write([]byte(sendMessageResp))
			}))
			defer cleanup()

			err := tg.Send(context.Background(), 123, msg)
			assert.NoError(t, err)
		})
	}
}

// a message Telegram may have taken is not sent again, and everything else is tried up to three times
func TestTgAPI_SendNotRepeatedOnLostAnswer(t *testing.T) {
	dropConnection := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if assert.NoError(t, err) {
			_ = conn.Close()
		}
	}
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	tbl := []struct {
		name        string
		answer      http.HandlerFunc
		sends, gets int32 // attempts
	}{
		{name: "connection closed without an answer", answer: dropConnection, sends: 1, gets: 3},
		{name: "answer is not JSON", answer: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("oops")) }, sends: 1, gets: 3},
		{name: "server error", answer: status(http.StatusBadGateway), sends: 1, gets: 3},
		{name: "too many requests", answer: status(http.StatusTooManyRequests), sends: 3, gets: 3},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			tg, cleanup := prepareTgAPI(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wantMethod := http.MethodGet
				if strings.HasSuffix(r.URL.Path, "/sendMessage") {
					wantMethod = http.MethodPost
				}
				assert.Equal(t, wantMethod, r.Method, r.URL.Path)
				tt.answer(w, r)
			})
			defer cleanup()

			require.Error(t, tg.Send(t.Context(), 123, "hello"))
			assert.Equal(t, tt.sends, calls.Swap(0), "attempts to send a message")
			_, err := tg.GetUpdates(t.Context())
			require.Error(t, err)
			assert.Equal(t, tt.gets, calls.Load(), "attempts to get updates")
		})
	}
}

func TestTgAPI_SendRepeatedWhenNotConnected(t *testing.T) {
	tbl := []struct {
		name  string
		proxy func(*http.Request) (*url.URL, error)
	}{
		{name: "telegram", proxy: nil},
		{name: "proxy", proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.example.com:3128"})},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			tr := &http.Transport{Proxy: tt.proxy, DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
			}}
			tg := NewTelegramAPI("xxxsupersecretxxx", &http.Client{Transport: tr})
			require.Error(t, tg.Send(t.Context(), 123, "hello"))
			assert.Equal(t, int32(3), calls.Load())
		})
	}
}

// regression: a canceled send returned a redacted text error that errors.Is did not match
func TestTgAPI_SendCanceled(t *testing.T) {
	for _, attempt := range []int32{1, 3} {
		t.Run(fmt.Sprintf("attempt %d", attempt), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			tg, cleanup := prepareTgAPI(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) < attempt {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				cancel()
				<-r.Context().Done()
			})
			defer cleanup()

			require.ErrorIs(t, tg.Send(ctx, 123, "hello"), context.Canceled)
			assert.Equal(t, attempt, calls.Load(), "the message is not sent again")
		})
	}
}

const profilePhotosResp = `{
   "ok": true,
   "result": {
      "total_count": 1,
      "photos": [
         [
            {
               "file_id": "1",
               "file_unique_id": "A",
               "file_size": 8900,
               "width": 200,
               "height": 200
            }
         ]
      ]
   }
}`

const getFileResp = `{
   "ok": true,
   "result": {
      "file_id": "1",
      "file_unique_id": "A",
      "file_size": 8900,
      "file_path": "photos/file_0.jpg"
   }
}`

func TestTgAPI_Avatar(t *testing.T) {
	tg, cleanup := prepareTgAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.String(), "getUserProfilePhotos") {
			assert.Equal(t, "123", r.URL.Query().Get("user_id"))
			_, _ = w.Write([]byte(profilePhotosResp))
			return
		}

		assert.Equal(t, "1", r.URL.Query().Get("file_id"))
		_, _ = w.Write([]byte(getFileResp))

	}))
	defer cleanup()

	avatarURL, err := tg.Avatar(context.Background(), 123)
	assert.NoError(t, err)

	expected := fmt.Sprintf("https://api.telegram.org/file/bot%s/photos/file_0.jpg", tg.token)
	assert.Equal(t, expected, avatarURL)
}

const errorResp = `{"ok":false,"error_code":400,"description":"Very bad request"}`

func TestTgAPI_Error(t *testing.T) {
	tg, cleanup := prepareTgAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errorResp))
	}))
	defer cleanup()

	_, err := tg.GetUpdates(context.Background())
	assert.EqualError(t, err, "failed to fetch updates: unexpected telegram API status code 400, error: \"Very bad request\"")
}

// mockRoundTripper redirects all incoming requests to mock url
type mockRoundTripper struct{ url string }

func (m mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	u, _ := url.Parse(m.url)
	r.URL.Host = u.Host
	r.URL.Scheme = u.Scheme
	return http.DefaultClient.Do(r)
}

const getMeResp = `{
   "ok": true,
   "result": {
      "id": 123456789,
      "is_bot": true,
      "first_name": "Test auth bot",
      "username": "RemarkAuthBot",
      "can_join_groups": true,
      "can_read_all_group_messages": false,
      "supports_inline_queries": false
   }
}
`

func prepareTgAPI(t *testing.T, h http.HandlerFunc) (tg *tgAPI, cleanup func()) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Contains(t, r.URL.String(), "xxxsupersecretxxx")

		if strings.Contains(r.URL.String(), "getMe") {
			_, _ = w.Write([]byte(getMeResp))
			return
		}

		h(w, r)
	}))

	client := &http.Client{
		Transport: mockRoundTripper{srv.URL},
	}

	return NewTelegramAPI("xxxsupersecretxxx", client).(*tgAPI), srv.Close
}

func TestTelegram_APIBaseURLRedirectsEveryCall(t *testing.T) {
	// the reason this exists: without it nothing can answer as Telegram, so the whole provider,
	// its polling and its avatar path are only reachable against the live API
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			fmt.Fprint(w, `{"ok":true,"result":{"id":1,"is_bot":true,"username":"testbot"}}`)
		case strings.HasSuffix(r.URL.Path, "/getFile"):
			fmt.Fprint(w, `{"ok":true,"result":{"file_path":"photos/file_0.jpg"}}`)
		case strings.HasSuffix(r.URL.Path, "/getUserProfilePhotos"):
			fmt.Fprint(w, `{"ok":true,"result":{"photos":[[{"file_id":"pic1"}]]}}`)
		default:
			fmt.Fprint(w, `{"ok":true,"result":[]}`)
		}
	}))
	defer ts.Close()

	tg, err := NewTelegramAPIWithBaseURL("secret-token", ts.Client(), ts.URL)
	require.NoError(t, err)

	bot, err := tg.BotInfo(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "testbot", bot.Username)

	avatarURL, err := tg.Avatar(context.Background(), 1)
	require.NoError(t, err)
	// the file path is derived from the same base, so a fake serves downloads too
	assert.True(t, strings.HasPrefix(avatarURL, ts.URL+"/file/bot"), "avatar URL ignored the base: %s", avatarURL)
	assert.Contains(t, avatarURL, "photos/file_0.jpg")

	require.NotEmpty(t, paths, "no call reached the substitute API")
	for _, p := range paths {
		assert.Contains(t, p, "/botsecret-token/", "call did not carry the bot token path: %s", p)
	}
}

func TestTelegram_APIBaseURLDefaultsToPublic(t *testing.T) {
	// the existing constructor has to keep addressing Telegram, and an empty base must not
	// produce requests to "/bot<token>/getMe" against nothing. "/" is the case that made the
	// order matter: trimmed first it is empty and falls back, checked first it is a valid base
	for _, base := range []string{"", "/", TelegramAPIBaseURL + "/"} {
		t.Run("base "+strconv.Quote(base), func(t *testing.T) {
			api, err := NewTelegramAPIWithBaseURL("t", http.DefaultClient, base)
			require.NoError(t, err)
			assert.Equal(t, TelegramAPIBaseURL, api.(*tgAPI).baseURL)
		})
	}

	t.Run("default constructor", func(t *testing.T) {
		assert.Equal(t, TelegramAPIBaseURL, NewTelegramAPI("t", http.DefaultClient).(*tgAPI).baseURL)
	})
}

func TestTelegram_APIBaseURLRejectsUnusableValues(t *testing.T) {
	// every request carries the bot token in its path, so a base that resolves somewhere else
	// ships the token there. TrimSuffix alone is not a guard
	for name, base := range map[string]string{
		"userinfo redirects the host": "https://api.telegram.org@evil.tld",
		"no scheme":                   "api.telegram.org",
		"wrong scheme":                "ftp://api.telegram.org",
		"opaque":                      "https:api.telegram.org",
		"no host":                     "https://",
		"carries a query":             "https://api.telegram.org?a=b",
		"carries a fragment":          "https://api.telegram.org#x",
		// both of these fail neturl.Parse, so they never reach the checks below and are refused
		// by the branch that used to wrap the parse error. *url.Error prints the URL it was given
		"credentialed and malformed": "https://user:pa%zzss@api.telegram.org/",
		"secret in place of a port":  "https://proxy.example.com:s3cr3t/tg",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewTelegramAPIWithBaseURL("t", http.DefaultClient, base)
			require.Error(t, err, "%s has to be refused", base)

			// the refusal is logged by whoever built the client, and the value it refused is
			// untrusted configuration. Without this the six rejections could each interpolate
			// the base back and stay green
			assert.NotContains(t, err.Error(), base,
				"the rejection echoed the base url it refused")
		})
	}

	t.Run("a path prefix is allowed", func(t *testing.T) {
		api, err := NewTelegramAPIWithBaseURL("t", http.DefaultClient, "https://proxy.example.com/tg")
		require.NoError(t, err)
		assert.Equal(t, "https://proxy.example.com/tg", api.(*tgAPI).baseURL)
	})

	t.Run("nil client is refused", func(t *testing.T) {
		_, err := NewTelegramAPIWithBaseURL("t", nil, TelegramAPIBaseURL)
		assert.Error(t, err)
	})
}

func TestTelegram_APIErrorDoesNotLeakTheToken(t *testing.T) {
	// a proxy standing in for the API controls the error text and can echo the request URI into
	// it, which carries the token. Redacting by URL shape would not catch what the upstream chose
	// to send back, so the token itself is scrubbed
	const token = "1234567:SECRET-TOK_EN-x"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `{"description":"proxy failed while forwarding %s"}`, r.URL.RequestURI())
	}))
	defer ts.Close()

	tg, err := NewTelegramAPIWithBaseURL(token, ts.Client(), ts.URL)
	require.NoError(t, err)

	_, err = tg.BotInfo(context.Background())
	require.Error(t, err)
	assert.NotContains(t, err.Error(), token, "the bot token reached the error text: %s", err)
	assert.Contains(t, err.Error(), "<redacted>")
}

func TestTelegram_AvatarDownloadUsesTheSuppliedClient(t *testing.T) {
	// the avatar path used to build its own http.Client, which drops the custom CA, client
	// certificates, redirect policy and proxy settings that live on the one the caller passed.
	// A TLS server proves it: only a client carrying the server's root can reach it, so if the
	// download still built its own the fetch would fail and the avatar would be dropped
	var served string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/getUserProfilePhotos"):
			fmt.Fprint(w, `{"ok":true,"result":{"photos":[[{"file_id":"pic1"}]]}}`)
		case strings.Contains(r.URL.Path, "/getFile"):
			fmt.Fprint(w, `{"ok":true,"result":{"file_path":"photos/file_0.jpg"}}`)
		default:
			served = r.URL.Path
			_, _ = w.Write([]byte("avatar-bytes"))
		}
	}))
	defer ts.Close()

	tg, err := NewTelegramAPIWithBaseURL("tok", ts.Client(), ts.URL)
	require.NoError(t, err)

	saver := &mockContentSaver{}
	th := TelegramHandler{L: logger.NoOp, ProviderName: "telegram", Telegram: tg, AvatarSaver: saver}

	avatarURL, err := tg.Avatar(context.Background(), 1)
	require.NoError(t, err)

	got := th.saveTelegramAvatar(context.Background(), "u1", avatarURL)

	require.NotEmpty(t, got, "the avatar was dropped, so the download did not use the supplied client")
	assert.Contains(t, served, "/file/bot", "the download did not go through the file path: %s", served)
	assert.Equal(t, []byte("avatar-bytes"), saver.content, "the fetched bytes were not stored")
}

func TestTelegram_AvatarDownloadFallsBackToTheDefaultClient(t *testing.T) {
	// the companion to the case above, and the one that was missing. *tgAPI satisfies
	// telegramAvatarClientProvider whichever constructor built it, so an API from NewTelegramAPI
	// answers the capability with a nil client. Treating that as "no client available" drops the
	// avatar for every caller of the original constructor, which is all of them
	var served string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = r.URL.Path
		_, _ = w.Write([]byte("avatar-bytes"))
	}))
	defer ts.Close()

	saver := &mockContentSaver{}
	th := TelegramHandler{L: logger.NoOp, ProviderName: "telegram", Telegram: NewTelegramAPI("tok", http.DefaultClient),
		AvatarSaver: saver}

	got := th.saveTelegramAvatar(context.Background(), "u1", ts.URL+"/file/bottok/photos/file_0.jpg")

	require.NotEmpty(t, got, "the avatar was dropped for an API built with NewTelegramAPI")
	assert.Contains(t, served, "/file/bot", "the download did not go through the file path: %s", served)
	assert.Equal(t, []byte("avatar-bytes"), saver.content, "the fetched bytes were not stored")
}

func TestTelegram_APIBaseURLRejectsShapesThatMoveTheToken(t *testing.T) {
	// the validator reads the parsed URL while request and Avatar build the request from the
	// string, so a shape that parses to something empty but serializes to something else slips
	// between the two. Both of these passed the checks and changed where the token went
	for _, base := range []string{"https://proxy.example.com/tg?", "https://proxy.example.com/tg#"} {
		t.Run(base, func(t *testing.T) {
			_, err := NewTelegramAPIWithBaseURL("tok", http.DefaultClient, base)
			assert.Error(t, err, "accepted a base that does not survive being formatted into a URL")
		})
	}
}

func TestTelegram_APIErrorDoesNotLeakAnEncodedToken(t *testing.T) {
	// a proxy standing in for the API decides how it echoes the request URI, and percent-encoding
	// it defeats both the exact-substring scrub and the /bot<token>/ shape regex
	const token = "1234567:SECRET-TOK_EN-x"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `{"description":%q}`, "forwarding "+url.QueryEscape(r.URL.RequestURI()))
	}))
	defer srv.Close()

	tg, err := NewTelegramAPIWithBaseURL(token, srv.Client(), srv.URL)
	require.NoError(t, err)

	_, err = tg.BotInfo(context.Background())
	require.Error(t, err)
	assert.NotContains(t, err.Error(), token, "the raw token reached the error")
	assert.NotContains(t, err.Error(), url.QueryEscape(token), "the encoded token reached the error")
	decoded, decErr := url.QueryUnescape(err.Error())
	require.NoError(t, decErr)
	assert.NotContains(t, decoded, token, "the token is recoverable by decoding the error text")
}

func TestTelegram_BotInfoRejectsAnImplausibleUsername(t *testing.T) {
	// LoginHandler hands this value to an unauthenticated caller in its "bot" field. With a
	// caller-supplied base the answer comes from whatever host that points at, so an upstream that
	// echoes the request URI would publish the bot token through a public endpoint
	const token = "1234567:SECRET-TOK_EN-x"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"ok":true,"result":{"username":%q}}`, r.URL.RequestURI())
	}))
	defer srv.Close()

	tg, err := NewTelegramAPIWithBaseURL(token, srv.Client(), srv.URL)
	require.NoError(t, err)

	info, err := tg.BotInfo(context.Background())
	require.Error(t, err, "an echoed request URI was accepted as a bot username")
	assert.Nil(t, info)
	assert.NotContains(t, err.Error(), token, "the rejection itself leaked the token")
}

func TestTelegram_APIErrorDoesNotLeakADoubleEncodedToken(t *testing.T) {
	// one decoding pass turns %253A back into %3A and leaves the token just as readable
	const token = "1234567:SECRET-TOK_EN-x"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		doubled := url.QueryEscape(url.QueryEscape(r.URL.RequestURI()))
		fmt.Fprintf(w, `{"description":%q}`, "forwarding "+doubled)
	}))
	defer srv.Close()

	tg, err := NewTelegramAPIWithBaseURL(token, srv.Client(), srv.URL)
	require.NoError(t, err)

	_, err = tg.BotInfo(context.Background())
	require.Error(t, err)
	text := err.Error()
	for i := range 5 {
		assert.NotContains(t, text, token, "the token is recoverable after %d decoding passes", i)
		next, decErr := url.QueryUnescape(text)
		if decErr != nil || next == text {
			break
		}
		text = next
	}
}

func TestTelegram_APIBaseURLRejectsAPortWithoutAHost(t *testing.T) {
	// u.Host is non-empty for this, so a check on Host alone lets it through, and an unspecified
	// remote resolves to the local machine
	_, err := NewTelegramAPIWithBaseURL("tok", http.DefaultClient, "http://:9000")
	assert.Error(t, err, "accepted a base URL with a port and no host")
}

func TestTelegram_APIDoesNotFollowRedirects(t *testing.T) {
	// Go copies the previous URL into Referer on an https-to-https redirect, and every URL here
	// carries the bot token in its path, so following one hands the destination the token
	const token = "1234567:SECRET-TOK_EN-x"
	var refererSeen string
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refererSeen = r.Header.Get("Referer")
		fmt.Fprint(w, `{"ok":true,"result":{"username":"somebot"}}`)
	}))
	defer dest.Close()

	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/next", http.StatusFound)
	}))
	defer src.Close()

	client := src.Client()
	client.Transport = dest.Client().Transport // trusts both self-signed certs
	tg, err := NewTelegramAPIWithBaseURL(token, client, src.URL)
	require.NoError(t, err)

	_, err = tg.BotInfo(context.Background())
	require.Error(t, err, "the redirect was followed")
	assert.Empty(t, refererSeen, "the redirect target was reached and saw Referer %q", refererSeen)
	assert.NotContains(t, err.Error(), token, "the refusal itself leaked the token")
}

// mockContentSaver records what saveTelegramAvatar hands it
type mockContentSaver struct {
	content []byte
}

func (m *mockContentSaver) Put(_ authtoken.User, _ *http.Client) (string, error) { return "", nil }

func (m *mockContentSaver) PutContent(userID string, content io.Reader) (string, error) {
	b, err := io.ReadAll(content)
	if err != nil {
		return "", err
	}
	m.content = b
	return "avatar/" + userID + ".image", nil
}

// TestTelegram_APIErrorWithheldWhenEscapingIsMalformed pins the direction tokenRecoverable has to
// fail in. It gives up on the first unescape error, and a stray "%" anywhere in the text is enough
// to cause one, so answering "not recoverable" there would release a message whose encodings were
// never undone. The description here carries both: a double-encoded request URI, which needs two
// passes to read, and a bare "%" that stops the decoder before it gets there.
func TestTelegram_APIErrorWithheldWhenEscapingIsMalformed(t *testing.T) {
	const token = "1234567:SECRET-TOK_EN-x"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		doubled := url.QueryEscape(url.QueryEscape(r.URL.RequestURI()))
		fmt.Fprintf(w, `{"description":%q}`, "forwarding "+doubled+" at 100% load")
	}))
	defer srv.Close()

	tg, err := NewTelegramAPIWithBaseURL(token, srv.Client(), srv.URL)
	require.NoError(t, err)

	_, err = tg.BotInfo(context.Background())
	require.Error(t, err)

	// the whole text goes, since nothing here can show the token is absent from it
	assert.Contains(t, err.Error(), "text withheld", "the upstream text was released undecoded")

	text := err.Error()
	for i := range 5 {
		assert.NotContains(t, text, token, "the token is recoverable after %d decoding passes", i)
		next, decErr := url.QueryUnescape(text)
		if decErr != nil || next == text {
			break
		}
		text = next
	}
}

// TestTelegram_RedirectPolicyOfTheCallerIsKept covers the other half of the refusal. Refusing is
// the right default, but a client arriving with a CheckRedirect carries a decision its operator
// made about a base URL they chose themselves, and replacing it silently would override that.
//
// The hook is asserted to have run rather than merely to be present on the struct: a wrapper
// installed in front of it would satisfy the weaker check while doing something else entirely.
func TestTelegram_RedirectPolicyOfTheCallerIsKept(t *testing.T) {
	const token = "1234567:SECRET-TOK_EN-x"
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"ok":true,"result":{"username":"somebot"}}`)
	}))
	defer dest.Close()

	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/next", http.StatusFound)
	}))
	defer src.Close()

	var hookCalls int
	client := src.Client()
	client.Transport = dest.Client().Transport // trusts both self-signed certs
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		hookCalls++
		return nil // this operator allows the hop
	}

	tg, err := NewTelegramAPIWithBaseURL(token, client, src.URL)
	require.NoError(t, err)

	info, err := tg.BotInfo(context.Background())
	require.NoError(t, err, "the caller's policy was overridden by the refusal")
	assert.Equal(t, "somebot", info.Username)
	assert.Equal(t, 1, hookCalls, "the caller's CheckRedirect was not the hook that ran")
}
