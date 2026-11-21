package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quoxai/ward/verifiers/go/jcs"
)

func vectorsDir(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "..", "..", "vectors", "trust")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func loadVec(t *testing.T, rel string) *jcs.Object {
	t.Helper()
	v, err := readJSON(filepath.Join(vectorsDir(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	o, _ := jcs.AsObject(v)
	return o
}

func m(t *testing.T, o *jcs.Object, name string) jcs.Value {
	t.Helper()
	v, ok := o.Get(name)
	if !ok {
		t.Fatalf("missing %q", name)
	}
	return v
}

func mo(t *testing.T, o *jcs.Object, name string) *jcs.Object {
	t.Helper()
	x, ok := jcs.AsObject(m(t, o, name))
	if !ok {
		t.Fatalf("%q not an object", name)
	}
	return x
}

func writeJSON(t *testing.T, dir, name string, v jcs.Value) string {
	t.Helper()
	b, err := jcs.Canonicalize(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// envelopeCase returns the inputs of a named envelope vector.
func envelopeCase(t *testing.T, name string) *jcs.Object {
	t.Helper()
	vs, _ := jcs.AsArray(m(t, loadVec(t, "envelope/cases.json"), "vectors"))
	for _, v := range vs {
		o, _ := jcs.AsObject(v)
		if n, _ := jcs.AsString(m(t, o, "name")); n == name {
			return mo(t, o, "inputs")
		}
	}
	t.Fatalf("no envelope vector %q", name)
	return nil
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	valid := loadVec(t, "keyset/keyset-valid.json")
	ksFile := writeJSON(t, dir, "keyset.json", m(t, valid, "keyset"))
	rootFile := writeJSON(t, dir, "roots.json", m(t, valid, "pinned_roots"))

	jsonIn := envelopeCase(t, "JSON_VALID")
	jsonFile := writeJSON(t, dir, "artifact.json", m(t, mo(t, jsonIn, "envelope"), "json"))
	claimed, _ := jcs.AsString(m(t, jsonIn, "claimed_time"))
	purpose, _ := jcs.AsString(m(t, jsonIn, "purpose"))

	coseHex, _ := jcs.AsString(m(t, mo(t, envelopeCase(t, "COSE_VALID"), "envelope"), "cose_hex"))
	coseBytes, _ := hex.DecodeString(coseHex)
	coseFile := filepath.Join(dir, "artifact.cose")
	if err := os.WriteFile(coseFile, coseBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte{}, coseBytes...)
	tampered[len(tampered)-1] ^= 1
	tamperedFile := filepath.Join(dir, "tampered.cose")
	if err := os.WriteFile(tamperedFile, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		args  []string
		code  int
		first string
	}{
		{"json envelope VALID", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", purpose, "-time", claimed, jsonFile}, 0, "VALID"},
		{"json envelope, time from issued_at", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", purpose, jsonFile}, 0, "VALID"},
		{"cose VALID", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", purpose, "-time", claimed, coseFile}, 0, "VALID"},
		{"cose tampered signature", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", purpose, "-time", claimed, tamperedFile}, 1, "SIGNATURE_INVALID"},
		{"purpose the key lacks", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", "approval", "-time", claimed, jsonFile}, 1, "KEY_PURPOSE"},
		{"rollback", []string{"-keyset", ksFile, "-root", rootFile, "-purpose", purpose, "-last-seen-seq", "1000", jsonFile}, 1, "KEYSET_ROLLBACK"},
		{"key set as its own root", []string{"-keyset", ksFile, "-root", jsonFile, "-purpose", purpose, jsonFile}, 2, ""},
		{"missing flags", []string{jsonFile}, 2, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errOut := runCLI(c.args...)
			if code != c.code {
				t.Fatalf("exit %d want %d\nstdout: %s\nstderr: %s", code, c.code, out, errOut)
			}
			if first, _, _ := strings.Cut(out, "\n"); first != c.first {
				t.Fatalf("first line %q want %q", first, c.first)
			}
		})
	}
}
