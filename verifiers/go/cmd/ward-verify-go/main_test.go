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

// chainCase returns a named vector from chain/cases.json.
func chainCase(t *testing.T, name string) *jcs.Object {
	t.Helper()
	vs, _ := jcs.AsArray(m(t, loadVec(t, "chain/cases.json"), "vectors"))
	for _, v := range vs {
		o, _ := jcs.AsObject(v)
		if n, _ := jcs.AsString(m(t, o, "name")); n == name {
			return o
		}
	}
	t.Fatalf("no chain vector %q", name)
	return nil
}

// writeExport writes a chain vector's input as a ward-sdk ChainExport file
// ({chain_id, entries, tips}) and, when it has one, its public key as PEM.
func writeExport(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	in := mo(t, chainCase(t, name), "input")
	exp := &jcs.Object{Members: []jcs.Member{
		{Key: jcs.Str("chain_id"), Value: m(t, in, "chain_id")},
		{Key: jcs.Str("entries"), Value: m(t, in, "entries")},
	}}
	if tips, ok := jcs.AsArray(m(t, in, "tips")); ok {
		exp.Members = append(exp.Members, jcs.Member{Key: jcs.Str("tips"), Value: tips})
	}
	file := writeJSON(t, dir, name+".json", exp)
	pemFile := ""
	if p, ok := jcs.AsString(m(t, in, "public_key_pem")); ok {
		pemFile = filepath.Join(dir, name+".pem")
		if err := os.WriteFile(pemFile, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return file, pemFile
}

func TestCLIChain(t *testing.T) {
	dir := t.TempDir()
	valid := loadVec(t, "keyset/keyset-valid.json")
	ksFile := writeJSON(t, dir, "keyset.json", m(t, valid, "keyset"))
	rootFile := writeJSON(t, dir, "roots.json", m(t, valid, "pinned_roots"))

	plain, _ := writeExport(t, dir, "sdk_valid_chain")
	withTip, tipPem := writeExport(t, dir, "sdk_valid_chain_with_tip")
	badSig, _ := writeExport(t, dir, "sdk_tampered_bad_signature")
	beyond, _ := writeExport(t, dir, "tip_beyond_head")
	spec, specPem := writeExport(t, dir, "spec_v0_2_single_chain")
	specKeyID, _ := jcs.AsString(m(t, mo(t, chainCase(t, "spec_v0_2_single_chain"), "input"), "expected_key_id"))
	signed, signedPem := writeExport(t, dir, "tip_signed_intact")
	otherKey, _ := writeExport(t, dir, "tip_signed_by_other_key")
	cyrillic, _ := writeExport(t, dir, "v0_2_cyrillic_nfc_intact")
	dup := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dup, []byte(`{"chain_id":"ward:x","chain_id":"ward:y","entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		args  []string
		code  int
		lines []string
	}{
		{"v0.1 chain INTACT", []string{"chain", plain}, 0, []string{"INTACT", "head_seq: 3"}},
		{"signed tip, PEM key", []string{"chain", "-pubkey", tipPem, withTip}, 0, []string{"INTACT", "signatures_verified: 1"}},
		{"bad tip signature", []string{"chain", "-pubkey", tipPem, badSig}, 1, []string{"BROKEN", "reason: TIP_SIGNATURE_INVALID"}},
		{"tip beyond head", []string{"chain", beyond}, 3, []string{"PARTIAL", "reason: INCOMPLETE_CHAIN"}},
		{"v0.2 spec chain, opaque key_id", []string{"chain", "-pubkey", specPem, "-key-id", specKeyID, spec}, 0, []string{"INTACT", "signatures_verified: 1"}},
		{"v0.2 spec chain, key_id not bound", []string{"chain", "-pubkey", specPem, spec}, 1, []string{"BROKEN", "reason: KEY_ID_MISMATCH"}},
		{"tip key from key set", []string{"chain", "-keyset", ksFile, "-root", rootFile, signed}, 0, []string{"INTACT", "signatures_verified: 2"}},
		{"key set key lacks ward-tip", []string{"chain", "-keyset", ksFile, "-root", rootFile, otherKey}, 1, []string{"BROKEN", "reason: TIP_SIGNATURE_INVALID", "key_result: KEY_PURPOSE"}},
		{"key set rollback", []string{"chain", "-keyset", ksFile, "-root", rootFile, "-last-seen-seq", "1000", signed}, 1, []string{"BROKEN", "reason: TIP_SIGNATURE_INVALID", "key_result: KEYSET_ROLLBACK"}},
		{"require signatures, none", []string{"chain", "-require-signatures", plain}, 1, []string{"BROKEN", "reason: SIGNATURE_REQUIRED"}},
		{"duplicate member", []string{"chain", dup}, 1, []string{"BROKEN", "reason: SCHEMA_INVALID"}},
		{"NFC undecidable", []string{"chain", cyrillic}, 2, []string{"UNVERIFIABLE", "reason: NFC_UNVERIFIABLE"}},
		{"pubkey and keyset together", []string{"chain", "-pubkey", signedPem, "-keyset", ksFile, "-root", rootFile, signed}, 2, nil},
		{"keyset without root", []string{"chain", "-keyset", ksFile, signed}, 2, nil},
		{"no file", []string{"chain"}, 2, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errOut := runCLI(c.args...)
			if code != c.code {
				t.Fatalf("exit %d want %d\nstdout: %s\nstderr: %s", code, c.code, out, errOut)
			}
			got := strings.Split(strings.TrimRight(out, "\n"), "\n")
			for i, want := range c.lines {
				if i == 0 {
					if got[0] != want {
						t.Fatalf("first line %q want %q\n%s", got[0], want, out)
					}
					continue
				}
				found := false
				for _, l := range got {
					if l == want {
						found = true
					}
				}
				if !found {
					t.Fatalf("no line %q in\n%s", want, out)
				}
			}
		})
	}
}
