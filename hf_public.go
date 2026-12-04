package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	hfOAuth         = "https://huggingface.co/oauth/"
	hfAdminUser     = "lu-loen"
	hfSessionCookie = "__Host-tcpscope-admin"
	hfFlowCookie    = "__Host-tcpscope-login"
)

type hfPublicAccess struct {
	origin, clientID, clientSecret string
	key                            []byte
	client                         *http.Client
}

func hfPublicGate(next http.Handler) http.Handler {
	if os.Getenv("TCPSCOPE_HF_PUBLIC_DEMO") != "1" {
		return next
	}
	h := hfPublicAccess{
		origin: hfExpectedOrigin(), clientID: os.Getenv("OAUTH_CLIENT_ID"),
		clientSecret: os.Getenv("OAUTH_CLIENT_SECRET"), key: []byte(os.Getenv("SPACE_SIGNING_SECRET")),
		client: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	return h.gate(next)
}

func (h hfPublicAccess) enabled() bool {
	return strings.HasPrefix(h.origin, "https://") && len(h.key) >= 24 && h.clientID != ""
}

func (h hfPublicAccess) seal(purpose, value string) string {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte("tcpscope:" + purpose + ":" + value))
	return value + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (h hfPublicAccess) unseal(purpose, sealed string) (string, time.Time, bool) {
	value, _, ok := strings.Cut(sealed, ".")
	if !h.enabled() || !ok || !hmac.Equal([]byte(h.seal(purpose, value)), []byte(sealed)) {
		return "", time.Time{}, false
	}
	exp, data, ok := strings.Cut(value, ":")
	unix, err := strconv.ParseInt(exp, 10, 64)
	deadline := time.Unix(unix, 0)
	return data, deadline, ok && err == nil && time.Now().Before(deadline)
}

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func hfSetCookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: seconds,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

func randomURLString() (string, error) {
	var b [32]byte
	_, err := rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), err
}

func (h hfPublicAccess) login(w http.ResponseWriter, r *http.Request) {
	if !h.enabled() {
		http.Error(w, "管理员登录暂不可用", http.StatusServiceUnavailable)
		return
	}
	state, err := randomURLString()
	if err != nil {
		http.Error(w, "cannot start login", 500)
		return
	}
	verifier, err := randomURLString()
	if err != nil {
		http.Error(w, "cannot start login", 500)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	hfSetCookie(w, hfFlowCookie, h.seal("flow", strconv.FormatInt(time.Now().Add(5*time.Minute).Unix(), 10)+":"+state+":"+verifier), 300)
	q := url.Values{"response_type": {"code"}, "client_id": {h.clientID}, "scope": {"openid profile"},
		"state": {state}, "redirect_uri": {h.origin + "/auth/callback"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, hfOAuth+"authorize?"+q.Encode(), http.StatusSeeOther)
}

func (h hfPublicAccess) callback(w http.ResponseWriter, r *http.Request) {
	flow, _, ok := h.unseal("flow", cookieValue(r, hfFlowCookie))
	hfSetCookie(w, hfFlowCookie, "", -1)
	state, verifier, validFlow := strings.Cut(flow, ":")
	q := r.URL.Query()
	if !ok || !validFlow || !hmac.Equal([]byte(state), []byte(q.Get("state"))) || q.Get("code") == "" {
		http.Error(w, "登录未完成，请从管理员入口重试", http.StatusBadRequest)
		return
	}
	user, err := h.authorizedUser(r.Context(), q.Get("code"), verifier)
	if err != nil {
		http.Error(w, "Hugging Face 登录验证失败", http.StatusBadGateway)
		return
	}
	if user != hfAdminUser {
		http.Error(w, "仅 Space 所有者可以进入调试实验室", http.StatusForbidden)
		return
	}
	hfSetCookie(w, hfSessionCookie, h.seal("session", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)+":"+hfAdminUser), 3600)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h hfPublicAccess) authorizedUser(ctx context.Context, code, verifier string) (string, error) {
	form := url.Values{"client_id": {h.clientID}, "code": {code}, "grant_type": {"authorization_code"},
		"redirect_uri": {h.origin + "/auth/callback"}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, "POST", hfOAuth+"token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if h.clientSecret != "" {
		req.SetBasicAuth(h.clientID, h.clientSecret)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := h.oauthJSON(req, &token); err != nil {
		return "", err
	}
	if token.AccessToken == "" {
		return "", errors.New("missing access token")
	}
	req, err = http.NewRequestWithContext(ctx, "GET", hfOAuth+"userinfo", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	var info struct {
		User    string `json:"preferred_username"`
		Subject string `json:"sub"`
	}
	if err := h.oauthJSON(req, &info); err != nil {
		return "", err
	}
	if info.Subject == "" {
		return "", errors.New("missing verified subject")
	}
	return info.User, nil
}

func (h hfPublicAccess) oauthJSON(req *http.Request, target any) error {
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("OAuth endpoint returned non-200")
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(target)
}

var hfGuestUI = bytes.Replace(
	bytes.Replace(embeddedUI, []byte("<html lang=\"zh-CN\">"), []byte("<html lang=\"zh-CN\" data-hf-guest>"), 1),
	[]byte("</head>"),
	[]byte(`<style>
	[data-hf-guest] [data-workspace="http"], [data-hf-guest] [data-workspace-panel="http"], [data-hf-guest] .sidebar-foot-hint { display: none !important; }
	</style></head>`), 1)

func (h hfPublicAccess) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p := r.URL.Path
		if p == "/" && (r.Method == "GET" || r.Method == "HEAD") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(hfGuestUI)
			return
		}
		if p == "/auth/callback" && r.Method == "GET" {
			h.callback(w, r)
			return
		}
		admin, deadline, ok := h.unseal("session", cookieValue(r, hfSessionCookie))
		isAdmin := ok && admin == hfAdminUser
		if p == "/admin" && r.Method == "GET" {
			if !isAdmin {
				h.login(w, r)
				return
			}
			w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/api/") || p == "/api" {
			if !isAdmin {
				writeError(w, http.StatusUnauthorized, "admin_only", "Hugging Face owner sign-in required")
				return
			}
			ctx, cancel := context.WithDeadline(r.Context(), deadline)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		http.NotFound(w, r)
	})
}
