package main

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
)

func TestMeasuredRealityBranches(t *testing.T) {
	r, e := measureReality(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if r.Ordinary.Outcome != "verified_target" || r.Authenticated.Outcome != "verified_reality" ||
		!strings.HasPrefix(r.Address, "127.0.0.1:") || r.Ordinary.ClientHello == r.Authenticated.ClientHello ||
		!strings.Contains(r.Ordinary.ClientHello, hex.EncodeToString([]byte(realityLabName))) ||
		!strings.Contains(r.Authenticated.ClientHello, hex.EncodeToString([]byte(realityLabName))) {
		t.Fatal("measurement did not distinguish the real handshakes")
	}
}
