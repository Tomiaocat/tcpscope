package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	engine "github.com/xtls/reality"
	xnet "github.com/xtls/xray-core/common/net"
	xclient "github.com/xtls/xray-core/transport/internet/reality"
)

const realityLabName = "reality.tcpscope.test"

type realityMeasurement struct {
	Address       string     `json:"address"`
	SNI           string     `json:"sni"`
	Ordinary      realityLeg `json:"ordinary"`
	Authenticated realityLeg `json:"authenticated"`
}
type realityLeg struct {
	ClientHello string `json:"clientHelloHex"`
	Outcome     string `json:"outcome"`
	Fingerprint string `json:"certificateSHA256,omitempty"`
}

type helloRecorder struct {
	net.Conn
	wire []byte
}

func (c *helloRecorder) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if len(c.wire) < 4096 {
		c.wire = append(c.wire, p[:min(n, 4096-len(c.wire))]...)
	}
	return n, err
}
func (c *helloRecorder) firstHello() (string, error) {
	b := c.wire
	if len(b) < 9 || b[0] != 22 || b[5] != 1 {
		return "", errors.New("no observed TLS ClientHello")
	}
	n := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	bodySize := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	if n > len(b) || bodySize+9 > n {
		return "", errors.New("unexpected fragmented teaching ClientHello")
	}
	return hex.EncodeToString(b[:n]), nil
}

func localRealityCert() (tls.Certificate, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: realityLabName}, DNSNames: []string{realityLabName}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, Value: bytes.Repeat([]byte{0}, 768)}}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert, err
}

func measureReality(ctx context.Context) (realityMeasurement, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cert, targetLeaf, err := localRealityCert()
	if err != nil {
		return realityMeasurement{}, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return realityMeasurement{}, err
	}
	var short [8]byte
	if _, err := rand.Read(short[:]); err != nil {
		return realityMeasurement{}, err
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, SessionTicketsDisabled: true, CurvePreferences: []tls.CurveID{tls.X25519}}
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return realityMeasurement{}, err
	}
	defer target.Close()
	entry, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return realityMeasurement{}, err
	}
	defer entry.Close()
	deadline, _ := ctx.Deadline()
	_ = target.(*net.TCPListener).SetDeadline(deadline)
	_ = entry.(*net.TCPListener).SetDeadline(deadline)
	targetAddr := target.Addr().String()
	stopSockets := context.AfterFunc(ctx, func() { target.Close(); entry.Close() })
	defer stopSockets()
	go func() {
		for {
			raw, e := target.Accept()
			if e != nil {
				return
			}
			_ = raw.SetDeadline(deadline)
			go func() {
				defer raw.Close()
				t := tls.Server(raw, tlsCfg)
				p := make([]byte, 1)
				if _, e := io.ReadFull(t, p); e == nil && p[0] == 7 {
					_, _ = t.Write([]byte{17})
				}
			}()
		}
	}()
	cfg := &engine.Config{
		SessionTicketsDisabled: true, Type: "tcp", Dest: targetAddr, ServerNames: map[string]bool{realityLabName: true},
		PrivateKey: key.Bytes(), ShortIds: map[[8]byte]bool{short: true}, MaxTimeDiff: time.Minute,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != targetAddr {
				return nil, errors.New("only the per-run loopback target is permitted")
			}
			c, e := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp4", targetAddr)
			if e == nil {
				_ = c.SetDeadline(deadline)
			}
			return c, e
		},
	}
	// Tickets are disabled on both ends. Register an empty record profile to
	// skip the upstream target auto-probe and bound its per-config cache.
	engine.GlobalPostHandshakeRecordsLock.Lock()
	if engine.GlobalPostHandshakeRecordsLens == nil {
		engine.GlobalPostHandshakeRecordsLens = make(map[*engine.Config]map[string][]int)
	}
	engine.GlobalPostHandshakeRecordsLens[cfg] = make(map[string][]int)
	engine.GlobalPostHandshakeRecordsLock.Unlock()
	var entryWorkers sync.WaitGroup
	defer func() {
		cancel()
		_ = entry.Close()
		entryWorkers.Wait()
		engine.GlobalPostHandshakeRecordsLock.Lock()
		delete(engine.GlobalPostHandshakeRecordsLens, cfg)
		engine.GlobalPostHandshakeRecordsLock.Unlock()
	}()

	entryWorkers.Add(1)
	go func() {
		defer entryWorkers.Done()
		for {
			raw, e := entry.Accept()
			if e != nil {
				return
			}
			_ = raw.SetDeadline(deadline)
			entryWorkers.Add(1)
			go func() {
				defer entryWorkers.Done()
				defer raw.Close()
				conn, e := engine.Server(ctx, raw, cfg)
				if e != nil {
					return
				}
				p := make([]byte, 1)
				if _, e := io.ReadFull(conn, p); e == nil && p[0] == 7 {
					_, _ = conn.Write([]byte{27})
				}
			}()
		}
	}()
	result := realityMeasurement{Address: entry.Addr().String(), SNI: realityLabName}
	dial := func() (*helloRecorder, error) {
		c, e := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp4", result.Address)
		if e != nil {
			return nil, e
		}
		_ = c.SetDeadline(deadline)
		return &helloRecorder{Conn: c}, nil
	}
	ping := func(c net.Conn, expected byte) error {
		if _, e := c.Write([]byte{7}); e != nil {
			return e
		}
		p := make([]byte, 1)
		if _, e := io.ReadFull(c, p); e != nil {
			return e
		}
		if p[0] != expected {
			return errors.New("unexpected branch marker")
		}
		return nil
	}
	plainRaw, err := dial()
	if err != nil {
		return result, err
	}
	defer plainRaw.Close()
	roots := x509.NewCertPool()
	roots.AddCert(targetLeaf)
	plain := tls.Client(plainRaw, &tls.Config{ServerName: realityLabName, RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}})
	if err = plain.HandshakeContext(ctx); err != nil {
		return result, fmt.Errorf("plain handshake: %w", err)
	}
	presented := plain.ConnectionState().PeerCertificates[0]
	if !bytes.Equal(presented.Raw, targetLeaf.Raw) {
		return result, errors.New("ordinary client did not receive target certificate")
	}
	if err = ping(plain, 17); err != nil {
		return result, fmt.Errorf("plain ping: %w", err)
	}
	result.Ordinary.ClientHello, err = plainRaw.firstHello()
	if err != nil {
		return result, err
	}
	result.Ordinary.Outcome = "verified_target"
	fingerprint := sha256.Sum256(presented.Raw)
	result.Ordinary.Fingerprint = hex.EncodeToString(fingerprint[:])
	plainRaw.Close()

	authRaw, err := dial()
	if err != nil {
		return result, err
	}
	defer authRaw.Close()
	auth, err := xclient.UClient(authRaw, &xclient.Config{ServerName: realityLabName, PublicKey: key.PublicKey().Bytes(), ShortId: short[:], Fingerprint: "hellochrome_120"}, ctx, xnet.TCPDestination(xnet.LocalHostIP, 0))
	if err != nil {
		return result, fmt.Errorf("authenticated handshake: %w", err)
	}
	if err = ping(auth, 27); err != nil {
		return result, fmt.Errorf("auth ping: %w", err)
	}
	result.Authenticated.ClientHello, err = authRaw.firstHello()
	if err != nil {
		return result, err
	}
	result.Authenticated.Outcome = "verified_reality"
	return result, nil
}

var realitySlots = make(chan struct{}, 2)

func serveRealityMeasurement(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	// No body, addresses, credentials, proxy destinations or caller payloads.
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, 400, "no_input", "REALITY 实验不接收自定义参数")
		return
	}
	select {
	case realitySlots <- struct{}{}:
		defer func() { <-realitySlots }()
	default:
		writeError(w, 429, "reality_busy", "REALITY 实验暂忙，请稍后重试")
		return
	}
	measurement, err := measureReality(r.Context())
	if err != nil {
		writeError(w, 502, "reality_measurement_failed", "真实握手未完成，请重试；不会回放模拟结果")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "measurement": measurement})
}
