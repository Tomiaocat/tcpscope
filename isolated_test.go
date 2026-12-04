package main

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPublicExperimentsIsolation(t *testing.T) {
	const origin = "https://demo.example"
	t.Setenv("TCPSCOPE_HF_PUBLIC_DEMO", "")
	t.Setenv("TCPSCOPE_CONTROL_ORIGIN", origin)
	p, err := newExperimentPool(Config{DataDir: t.TempDir()}, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer p.reap(time.Now(), true)

	do := func(method, path, credential, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if method != "GET" {
			r.Header.Set("Origin", origin)
		}
		if credential != "" {
			r.Header.Set(experimentHeader, credential)
		}
		w := httptest.NewRecorder()
		p.serveHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable experiment response")
		}
		return w.Body.String()
	}
	if !strings.Contains(do("GET", "/", "", "", 200), "data-isolated-lab") {
		t.Fatal("wrong UI")
	}
	do("GET", "/api/status", "", "", 404)
	do("GET", "/api/ws", "", "", 404)
	w := httptest.NewRecorder()
	p.serveHTTP(w, httptest.NewRequest("POST", origin+"/api/experiments", nil))
	if w.Code != 403 {
		t.Fatal("cross-origin start accepted")
	}
	start := func() (id, key string) {
		t.Helper()
		var issued struct {
			ID         string
			Credential string
		}
		body := do("POST", "/api/experiments", "", "", 201)
		if err := json.Unmarshal([]byte(body), &issued); err != nil || issued.ID == "" || issued.Credential == "" {
			t.Fatal("new experiment did not return credential")
		}
		return issued.ID, issued.Credential
	}
	aid, a := start()
	time.Sleep(360 * time.Millisecond)
	bid, b := start()
	if aid == bid {
		t.Fatal("shared experiment")
	}
	aAddr, bAddr := p.items[aid].lab.demoAddr(), p.items[bid].lab.demoAddr()
	if aAddr == bAddr || !strings.HasPrefix(aAddr, "127.0.0.1:") || !strings.HasPrefix(bAddr, "127.0.0.1:") {
		t.Fatal("listeners are not separately bound to loopback")
	}

	body := do("POST", "/api/demo/ws/open", b, `{"path":"/demo/ws"}`, 200)
	var ws struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal([]byte(body), &ws); err != nil || ws.SessionID == "" {
		t.Fatal("failed to open B WebSocket")
	}
	_, akey, _ := strings.Cut(a, ".")
	for _, route := range []string{"/api/events?reveal=1", "/api/sessions", "/api/sessions/" + ws.SessionID} {
		do("GET", route, bid+"."+akey, "", 404)
	}
	do("DELETE", "/api/sessions/"+ws.SessionID, bid+"."+akey, "", 404)
	do("GET", "/api/sessions/"+ws.SessionID, a, "", 404)
	do("POST", "/api/tls", a, `{"enabled":true}`, 200)
	status := do("GET", "/api/status", b, "", 200)
	if !strings.Contains(status, `"enabled":false`) {
		t.Fatal("TLS setting leaked to B")
	}
	time.Sleep(160 * time.Millisecond)
	do("DELETE", "/api/sessions/"+ws.SessionID, a, "", 404)
	do("GET", "/api/sessions/"+ws.SessionID, b, "", 200)
	do("POST", "/api/demo/ws/send", b, `{"sessionId":"`+ws.SessionID+`","type":"text","data":"B-only-demo-marker"}`, 200)
	until := time.Now().Add(2 * time.Second)
	for {
		body = do("GET", "/api/events?reveal=1", b, "", 200)
		if strings.Contains(body, "B-only-demo-marker") && strings.Contains(body, `"direction":"S2C"`) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("B did not receive echo after A TLS switch")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(do("GET", "/api/events?reveal=1", a, "", 200), "B-only-demo-marker") {
		t.Fatal("B journal visible to A")
	}
	time.Sleep(160 * time.Millisecond)
	do("POST", "/api/demo/http", a, `{"path":"https://example.com/"}`, 400)
	time.Sleep(160 * time.Millisecond)
	do("DELETE", "/api/experiments/current", a, "", 200)
	do("GET", "/api/status", a, "", 404)
	do("GET", "/api/status", b, "", 200)
	p.reap(time.Now(), false)
	if c, err := net.DialTimeout("tcp", aAddr, 100*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("ended listener still open")
	}
	p.mu.Lock()
	p.items[bid].lastAction = time.Now().Add(-6 * time.Minute)
	p.mu.Unlock()
	do("GET", "/api/status", b, "", 404)
	p.reap(time.Now(), false)
	if len(p.items) != 0 {
		t.Fatal("expired experiment not collected")
	}
}

func TestEventPollingDoesNotSkipEarlierRecords(t *testing.T) {
	b := NewEventBus(250)
	for i := 0; i < 140; i++ {
		b.Publish(Event{Layer: "tls"})
	}
	batch := b.Next(0, 60)
	if len(batch) != 60 || batch[0].Seq != 1 || batch[59].Seq != 60 {
		t.Fatalf("unexpected first page: %d", len(batch))
	}
	if seq := b.Next(60, 60)[0].Seq; seq != 61 {
		t.Fatalf("skipped events, first sequence = %d", seq)
	}
}
