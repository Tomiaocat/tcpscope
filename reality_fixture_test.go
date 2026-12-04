package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestRealityCertificateFixture(t *testing.T) {
	// The embedded object is also consumed by standalone/offline HTML.
	fixture := regexp.MustCompile(`(?m)^      const cert = (\{[^\n]*\});$`).FindSubmatch(embeddedUI)
	if len(fixture) != 2 {
		t.Fatal("missing REALITY certificate fixture")
	}
	var item struct {
		PEM         string
		Fingerprint string
	}
	if err := json.Unmarshal(fixture[1], &item); err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode([]byte(item.PEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("expected a single public certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("www.google.com"); err != nil {
		t.Fatal(err)
	}
	fingerprint := fmt.Sprintf("%X", sha256.Sum256(cert.Raw))
	if fingerprint != strings.ReplaceAll(item.Fingerprint, ":", "") {
		t.Fatal("certificate fingerprint disagrees with metadata")
	}
	// Intentionally no wall-clock expiry assertion: this is a historical artifact.
}
