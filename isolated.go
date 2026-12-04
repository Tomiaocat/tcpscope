package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const experimentHeader = "X-Tcpscope-Experiment"

type experiment struct {
	digest                            [32]byte
	lab                               *Lab
	handler                           http.Handler
	created, lastAction, lastMutation time.Time
	inFlight                          int
	mutating, ended, reaping          bool
}

type experimentPool struct {
	mu             sync.Mutex
	items          map[string]*experiment
	newAfter       time.Time
	max            int
	idle, lifetime time.Duration
	certificate    *TLSManager
	origin         string
}

func newExperimentPool(cfg Config, origin string) (*experimentPool, error) {
	u, err := url.Parse(origin)
	if err != nil || origin == "" || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("isolated public mode requires the exact HTTPS origin")
	}
	cert, err := NewTLSManager(cfg)
	if err != nil {
		return nil, err
	}
	return &experimentPool{items: make(map[string]*experiment), max: 16, idle: 5 * time.Minute, lifetime: 20 * time.Minute, certificate: cert, origin: origin}, nil
}

func experimentRandom(n int) (string, error) {
	p := make([]byte, n)
	if _, err := rand.Read(p); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(p), nil
}

func (p *experimentPool) create(w http.ResponseWriter, r *http.Request) {
	id, e1 := experimentRandom(16)
	secret, e2 := experimentRandom(32)
	if e1 != nil || e2 != nil {
		writeError(w, 500, "entropy_unavailable", "could not start experiment")
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.items) >= p.max || now.Before(p.newAfter) {
		w.Header().Set("Retry-After", "2")
		writeError(w, 429, "lab_busy", "实验室暂忙，请稍后重试")
		return
	}
	p.newAfter = now.Add(350 * time.Millisecond)
	cfg := Config{DemoAddr: "127.0.0.1:0", DemoMode: "isolated", MaxSessions: 20}
	l := newLabWithTLS(cfg, p.certificate.isolatedCopy())
	if err := l.startDemo(false); err != nil {
		l.cancel()
		writeError(w, 503, "lab_unavailable", "实验室暂不可用")
		return
	}
	p.items[id] = &experiment{digest: sha256.Sum256([]byte(secret)), lab: l, handler: l.controlMux(), created: now, lastAction: now}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "credential": id + "." + secret})
}

func (p *experimentPool) expired(e *experiment, now time.Time) bool {
	return e.ended || now.Sub(e.lastAction) >= p.idle || now.Sub(e.created) >= p.lifetime
}

func (p *experimentPool) acquire(credential string, mutating bool) (string, *experiment, int) {
	id, key, ok := strings.Cut(credential, ".")
	if !ok || len(id) != 22 || len(key) != 43 {
		return "", nil, 404
	}
	digest := sha256.Sum256([]byte(key))
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.items[id]
	if e == nil || subtle.ConstantTimeCompare(digest[:], e.digest[:]) != 1 || p.expired(e, now) {
		return "", nil, 404
	}
	if e.inFlight >= 4 || (mutating && (e.mutating || now.Sub(e.lastMutation) < 150*time.Millisecond)) {
		return "", nil, 429
	}
	e.inFlight++
	if mutating {
		e.mutating = true
		e.lastAction = now
		e.lastMutation = now
	}
	return id, e, 0
}

func (p *experimentPool) release(e *experiment, mutating bool) {
	p.mu.Lock()
	e.inFlight--
	if mutating {
		e.mutating = false
	}
	p.mu.Unlock()
}

func (p *experimentPool) reap(now time.Time, all bool) {
	stale := make(map[string]*experiment)
	p.mu.Lock()
	for id, e := range p.items {
		if e.inFlight == 0 && !e.reaping && (all || p.expired(e, now)) {
			e.ended, e.reaping = true, true
			stale[id] = e
		}
	}
	p.mu.Unlock()
	for id, e := range stale {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		e.lab.Shutdown(ctx)
		cancel()
		p.mu.Lock()
		delete(p.items, id)
		p.mu.Unlock()
	}
}

var experimentUI = bytes.Replace(embeddedUI, []byte(`<html lang="zh-CN">`), []byte(`<html lang="zh-CN" data-isolated-lab>`), 1)

func publicExperimentRoute(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/status", "/api/sessions", "/api/events", "/api/cert":
		return r.Method == http.MethodGet
	case "/api/tls", "/api/demo/http", "/api/demo/journey", "/api/demo/ws/open", "/api/demo/ws/send", "/api/demo/ws/close":
		return r.Method == http.MethodPost
	}
	if strings.HasPrefix(r.URL.Path, "/api/sessions/") {
		id := strings.TrimPrefix(r.URL.Path, "/api/sessions/")
		return !strings.Contains(id, "/") && id != "" && (r.Method == http.MethodGet || r.Method == http.MethodDelete)
	}
	return false
}

func (p *experimentPool) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(experimentUI)
		return
	}
	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead
	if mutating && r.Header.Get("Origin") != p.origin {
		writeError(w, 403, "unexpected_origin", "use the configured Space HTTPS address")
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/demo/reality" {
		serveRealityMeasurement(w, r)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/experiments" {
		p.create(w, r)
		return
	}
	ending := r.Method == http.MethodDelete && r.URL.Path == "/api/experiments/current"
	if !ending && !publicExperimentRoute(r) {
		http.NotFound(w, r)
		return
	}
	_, e, code := p.acquire(r.Header.Get(experimentHeader), mutating)
	if code != 0 {
		if code == 429 {
			writeError(w, 429, "experiment_busy", "实验正在处理另一项操作，请稍后重试")
		} else {
			writeError(w, 404, "experiment_missing", "实验不存在或已结束，请开启新实验")
		}
		return
	}
	defer p.release(e, mutating)
	if ending {
		p.mu.Lock()
		e.ended = true
		p.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	// Never accept a forwarding address. The handlers only connect to this
	// experiment's 127.0.0.1 socket; JSON and trace memory are bounded.
	if r.ContentLength > 8192 {
		writeError(w, 413, "input_too_large", "实验输入不能超过 8 KiB")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.URL.Path == "/api/events" {
		q := r.URL.Query()
		q.Set("limit", "60")
		r.URL.RawQuery = q.Encode()
	}
	r.Header.Del(experimentHeader)
	e.handler.ServeHTTP(w, r)
}

func runIsolated(cfg Config) error {
	pool, err := newExperimentPool(cfg, hfExpectedOrigin())
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.ControlAddr)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: withSecurityHeaders(http.HandlerFunc(pool.serveHTTP)), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-ctx.Done():
				return
			case t := <-ticker.C:
				pool.reap(t, false)
			}
		}
	}()
	exited := make(chan error, 1)
	go func() { exited <- server.Serve(ln) }()
	log.Print("tcpscope isolated loopback experiments ready")
	select {
	case <-ctx.Done():
	case err = <-exited:
		stop()
	}
	wait, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if server.Shutdown(wait) != nil {
		_ = server.Close()
	}
	<-finished
	pool.reap(time.Now(), true)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
