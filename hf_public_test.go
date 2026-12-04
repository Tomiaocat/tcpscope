package main

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type oauthTransport func(*http.Request) (*http.Response, error)

func (f oauthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHFPublicGate(t *testing.T) {
	const origin = "https://lu-loen-alex.hf.space"
	t.Setenv("TCPSCOPE_CONTROL_ORIGIN", origin)
	h := hfPublicAccess{origin: origin, clientID: "test-client", key: []byte("test-signing-secret-for-tests-only")}
	path := ""
	handler := h.gate(hfControlOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.WriteHeader(204)
	})))
	do := func(method, p, origin string, cookie *http.Cookie, expected int) *httptest.ResponseRecorder {
		t.Helper()
		path = ""
		r := httptest.NewRequest(method, originOrSpace(origin)+p, nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("%s %s = %d, want %d (passed through: %s)", method, p, w.Code, expected, path)
		}
		return w
	}
	root := do("GET", "/", "", nil, 200)
	if !strings.Contains(root.Body.String(), `<html lang="zh-CN" data-hf-guest>`) || !strings.Contains(root.Body.String(), `href="/admin"`) {
		t.Fatal("guest UI missing")
	}
	for _, p := range []string{"/api", "/api/status", "/api/tls", "/api/sessions", "/api/sessions/1", "/api/events?reveal=1", "/api/ws", "/api/demo/journey", "/api/cert", "/api%2fstatus"} {
		do("GET", p, origin, nil, 401)
		do("POST", p, origin, nil, 401)
	}
	do("GET", "//api/status", "", nil, 404)
	do("GET", "/demo/hello", "", nil, 404)
	do("GET", "/auth/callback?state=fake&code=fake", "", nil, 400)
	do("GET", "/admin", "", nil, 303)
	mkSession := func(exp time.Time, user string) *http.Cookie {
		return &http.Cookie{Name: hfSessionCookie, Value: h.seal("session", strconv.FormatInt(exp.Unix(), 10)+":"+user)}
	}
	do("GET", "/api/status", "", mkSession(time.Now().Add(-time.Minute), hfAdminUser), 401)
	do("GET", "/api/status", "", mkSession(time.Now().Add(time.Minute), "another-user"), 401)
	session := mkSession(time.Now().Add(time.Minute), hfAdminUser)
	bad := *session
	bad.Value += "tampered"
	do("GET", "/api/status", "", &bad, 401)
	do("GET", "/api/status", "", session, 204)
	if w := do("GET", "/admin", "", session, 204); w.Header().Get("Content-Security-Policy") != "frame-ancestors 'none'" {
		t.Fatal("admin can be framed")
	}
	do("POST", "/api/tls", "https://other.example", session, 403)
	do("POST", "/api/tls", origin, session, 204)
	h.clientID = ""
	handler = h.gate(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("missing configuration opened handler") }))
	do("GET", "/", "", nil, 200)
	do("GET", "/admin", "", nil, 503)
	do("GET", "/api/status", "", session, 401)
}

func originOrSpace(origin string) string {
	if origin == "" {
		return "https://lu-loen-alex.hf.space"
	}
	return origin
}

func TestHFOAuthOnlyOwnerGetsCookie(t *testing.T) {
	const origin = "https://lu-loen-alex.hf.space"
	for _, user := range []string{"alice", hfAdminUser} {
		t.Run(user, func(t *testing.T) {
			var challenge string
			transport := oauthTransport(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.String() {
				case hfOAuth + "token":
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					checksum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
					if base64.RawURLEncoding.EncodeToString(checksum[:]) != challenge || r.PostForm.Get("redirect_uri") != origin+"/auth/callback" {
						t.Fatal("incorrect PKCE callback")
					}
					body = `{"access_token":"fake-test-token"}`
				case hfOAuth + "userinfo":
					if r.Header.Get("Authorization") != "Bearer fake-test-token" {
						t.Fatal("missing OAuth bearer")
					}
					body = `{"sub":"verified-user-id","preferred_username":"` + user + `"}`
				default:
					t.Fatal("unknown OAuth path", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			h := hfPublicAccess{origin: origin, clientID: "test", key: []byte("test-signing-secret-for-tests-only"), client: &http.Client{Transport: transport}}
			handler := h.gate(http.NotFoundHandler())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", origin+"/admin", nil))
			redirect, err := url.Parse(w.Header().Get("Location"))
			if w.Code != 303 || err != nil || redirect.Host != "huggingface.co" || redirect.Query().Get("scope") != "openid profile" {
				t.Fatal("missing sign-in redirect", w.Code)
			}
			c := w.Result().Cookies()[0]
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "" {
				t.Fatal("insecure login cookie")
			}
			challenge = redirect.Query().Get("code_challenge")
			r := httptest.NewRequest("GET", origin+"/auth/callback?code=test&state="+redirect.Query().Get("state"), nil)
			r.AddCookie(c)
			w = httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if user != hfAdminUser {
				if w.Code != 403 || len(w.Result().Cookies()) != 1 {
					t.Fatal("non-owner received access", w.Code)
				}
				return
			}
			if w.Code != 303 || w.Header().Get("Location") != "/admin" || len(w.Result().Cookies()) != 2 {
				t.Fatal("owner did not get session")
			}
			_, _, ok := h.unseal("session", w.Result().Cookies()[1].Value)
			if !ok {
				t.Fatal("invalid admin session")
			}
		})
	}
}
