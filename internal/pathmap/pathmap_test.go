package pathmap

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"testing"
)

func TestResolveExact(t *testing.T) {
	m := New("anything")
	got, ok := m.Resolve("/api/v1/passport/auth/login")
	if !ok || got != "/api/v1/passport/auth/login" {
		t.Fatalf("exact match failed: got=%q ok=%v", got, ok)
	}
}

func TestResolvePrefix(t *testing.T) {
	m := New("anything")
	in := "/api/v1/guest/payment/notify/stripe/abc-uuid"
	got, ok := m.Resolve(in)
	if !ok || got != in {
		t.Fatalf("prefix match failed: got=%q ok=%v", got, ok)
	}
}

func TestResolveHash(t *testing.T) {
	password := "hunter2"
	m := New(password)

	real := "/api/v1/user/info"
	want := sha1.Sum([]byte(real + "#" + password))
	hash := hex.EncodeToString(want[:])

	got, ok := m.Resolve("/" + hash)
	if !ok || got != real {
		t.Fatalf("hash match failed: hash=%s got=%q ok=%v", hash, got, ok)
	}
}

func TestHashFor(t *testing.T) {
	pw := "abc"
	got := HashFor("/api/v1/user/info", pw)
	if !strings.HasPrefix(got, "/") || len(got) != 41 {
		t.Fatalf("HashFor wrong shape: %q", got)
	}
}

func TestUnknownPathReturnsFalse(t *testing.T) {
	m := New("p")
	got, ok := m.Resolve("/nope/whatever")
	if ok {
		t.Fatalf("expected ok=false, got=%q", got)
	}
}
