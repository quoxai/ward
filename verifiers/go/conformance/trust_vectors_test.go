// Package conformance runs the shared TRUST-LAYER P1 vectors
// (vectors/trust/**, read in place from the WARD repo, never copied) against
// the Go verifier. Every vector must give the identical bytes (canon/jcs) or
// the identical result code, notes and warnings (keyset, envelope) recorded
// by the TS reference (ward-sdk) and the Python port (quoxproof). A vector
// file with no handler fails the suite, so a new group can never be skipped
// silently. Mirrors ward-sdk conformance/trust-vectors.test.ts.
package conformance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/quoxai/ward/verifiers/go/chain"
	"github.com/quoxai/ward/verifiers/go/cose"
	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/keyset"
	"github.com/quoxai/ward/verifiers/go/verify"
	"github.com/quoxai/ward/verifiers/go/wardcanon"
)

// vectorsDir is <module root>/../../vectors/trust, found by walking up to go.mod.
func vectorsDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
	return filepath.Join(dir, "..", "..", "vectors", "trust")
}

func load(t *testing.T, rel string) *jcs.Object {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorsDir(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcs.ParseUTF8(b)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	o, ok := jcs.AsObject(v)
	if !ok {
		t.Fatalf("%s: not an object", rel)
	}
	return o
}

// --- small accessors ----------------------------------------------------------

func get(t *testing.T, o *jcs.Object, name string) jcs.Value {
	t.Helper()
	v, ok := o.Get(name)
	if !ok {
		t.Fatalf("missing member %q", name)
	}
	return v
}

func obj(t *testing.T, o *jcs.Object, name string) *jcs.Object {
	t.Helper()
	v, ok := jcs.AsObject(get(t, o, name))
	if !ok {
		t.Fatalf("member %q is not an object", name)
	}
	return v
}

func str(t *testing.T, o *jcs.Object, name string) string {
	t.Helper()
	s, ok := jcs.AsString(get(t, o, name))
	if !ok {
		t.Fatalf("member %q is not a string", name)
	}
	return s
}

func arr(t *testing.T, o *jcs.Object, name string) []jcs.Value {
	t.Helper()
	a, ok := jcs.AsArray(get(t, o, name))
	if !ok {
		t.Fatalf("member %q is not an array", name)
	}
	return a
}

func optStr(o *jcs.Object, name string) *string {
	v, ok := o.Get(name)
	if !ok {
		return nil
	}
	s, ok := jcs.AsString(v)
	if !ok {
		return nil
	}
	return &s
}

func strList(t *testing.T, o *jcs.Object, name string) []string {
	t.Helper()
	out := []string{}
	for _, e := range arr(t, o, name) {
		s, ok := jcs.AsString(e)
		if !ok {
			t.Fatalf("%q holds a non-string", name)
		}
		out = append(out, s)
	}
	return out
}

func objects(t *testing.T, vs []jcs.Value) []*jcs.Object {
	t.Helper()
	out := make([]*jcs.Object, 0, len(vs))
	for _, v := range vs {
		o, ok := jcs.AsObject(v)
		if !ok {
			t.Fatal("expected an object")
		}
		out = append(out, o)
	}
	return out
}

// untag decodes the canon/jcs input tags: {"$f64": "<16 hex>"} and {"$utf16": [units]}.
func untag(t *testing.T, v jcs.Value) jcs.Value {
	t.Helper()
	switch x := v.(type) {
	case []jcs.Value:
		out := make([]jcs.Value, len(x))
		for i, e := range x {
			out[i] = untag(t, e)
		}
		return out
	case *jcs.Object:
		if len(x.Members) == 1 {
			name, _ := x.Members[0].Key.GoString()
			switch name {
			case "$f64":
				h, _ := jcs.AsString(x.Members[0].Value)
				b, err := hex.DecodeString(h)
				if err != nil || len(b) != 8 {
					t.Fatalf("bad $f64 %q", h)
				}
				return math.Float64frombits(binary.BigEndian.Uint64(b))
			case "$utf16":
				units, _ := jcs.AsArray(x.Members[0].Value)
				s := make(jcs.String, len(units))
				for i, u := range units {
					s[i] = uint16(u.(float64))
				}
				return s
			case "$nest":
				// {"$nest": {depth, container: "array" | "object", leaf}}: leaf wrapped in depth containers
				spec, ok := jcs.AsObject(x.Members[0].Value)
				if !ok {
					t.Fatal("bad $nest")
				}
				depth, _ := get(t, spec, "depth").(float64)
				container := str(t, spec, "container")
				v := untag(t, get(t, spec, "leaf"))
				for d := 0; d < int(depth); d++ {
					if container == "array" {
						v = []jcs.Value{v}
					} else {
						v = &jcs.Object{Members: []jcs.Member{{Key: jcs.String{'a'}, Value: v}}}
					}
				}
				return v
			}
		}
		out := &jcs.Object{}
		for _, m := range x.Members {
			out.Members = append(out.Members, jcs.Member{Key: m.Key, Value: untag(t, m.Value)})
		}
		return out
	}
	return v
}

// --- runners ------------------------------------------------------------------

type jcsResult struct {
	Output  string
	UTF8Hex string
	Reject  string
}

func runJcs(t *testing.T, vec *jcs.Object) jcsResult {
	t.Helper()
	var value jcs.Value
	var err error
	if text, ok := vec.Get("input_json_text"); ok {
		s, isStr := text.(jcs.String)
		if !isStr {
			t.Fatal("input_json_text is not a string")
		}
		value, err = jcs.Parse(s)
	} else {
		value = untag(t, get(t, vec, "input"))
	}
	if err == nil {
		var out []byte
		out, err = jcs.Canonicalize(value)
		if err == nil {
			return jcsResult{Output: string(out), UTF8Hex: hex.EncodeToString(out)}
		}
	}
	if je, ok := err.(*jcs.Error); ok {
		return jcsResult{Reject: je.Code}
	}
	t.Fatalf("unexpected error type %T: %v", err, err)
	return jcsResult{}
}

func expectedJcs(t *testing.T, o *jcs.Object) jcsResult {
	t.Helper()
	if r, ok := o.Get("reject"); ok {
		s, _ := jcs.AsString(r)
		return jcsResult{Reject: s}
	}
	return jcsResult{Output: str(t, o, "output"), UTF8Hex: str(t, o, "utf8_hex")}
}

func ctxOf(t *testing.T, in *jcs.Object) verify.Context {
	t.Helper()
	ctx := verify.Context{
		Keyset:                 get(t, in, "keyset"),
		PinnedRoots:            keyset.PinnedKeysFromValue(get(t, in, "pinned_roots")),
		TrustedTimeAuthorities: keyset.PinnedKeysFromValue(get(t, in, "trusted_time_authorities")),
	}
	if n, ok := get(t, in, "last_seen_seq").(float64); ok {
		ctx.LastSeenSeq = &n
	}
	return ctx
}

type summary struct {
	Result   string
	Notes    []string
	Warnings []string
}

func summarise(r verify.Result) summary {
	s := summary{Result: r.Result, Notes: r.Notes, Warnings: r.Warnings}
	if s.Notes == nil {
		s.Notes = []string{}
	}
	if s.Warnings == nil {
		s.Warnings = []string{}
	}
	return s
}

func expected(t *testing.T, v *jcs.Object) summary {
	t.Helper()
	return summary{
		Result:   str(t, v, "expected_result_code"),
		Notes:    strList(t, v, "expected_notes"),
		Warnings: strList(t, v, "expected_warnings"),
	}
}

func runKeysetCase(t *testing.T, v *jcs.Object) verify.Result {
	t.Helper()
	in := obj(t, v, "inputs")
	a := obj(t, in, "artifact")
	signed, err := hex.DecodeString(str(t, a, "signed_bytes_hex"))
	if err != nil {
		t.Fatal(err)
	}
	art := verify.Artifact{
		Alg:               str(t, a, "alg"),
		KeyID:             str(t, a, "key_id"),
		Purpose:           str(t, a, "purpose"),
		Sig:               str(t, a, "sig"),
		SignedBytes:       signed,
		ClaimedTime:       str(t, a, "claimed_time"),
		EmbeddedPublicKey: optStr(a, "embedded_public_key"),
	}
	if tp, ok := a.Get("time_proof"); ok {
		art.TimeProof = tp
	}
	return verify.VerifyArtifact(art, ctxOf(t, in))
}

func runEnvelopeCase(t *testing.T, v *jcs.Object) verify.Result {
	t.Helper()
	in := obj(t, v, "inputs")
	env := obj(t, in, "envelope")
	opts := verify.EnvelopeOptions{
		Context:     ctxOf(t, in),
		Purpose:     str(t, in, "purpose"),
		ClaimedTime: str(t, in, "claimed_time"),
	}
	switch form := str(t, env, "form"); form {
	case "json":
		return verify.VerifyJSONEnvelope(get(t, env, "json"), opts)
	case "cose_sign1":
		b, err := hex.DecodeString(str(t, env, "cose_hex"))
		if err != nil {
			t.Fatal(err)
		}
		return cose.VerifySign1(b, opts)
	default:
		t.Fatalf("unknown envelope form %q", form)
	}
	return verify.Result{}
}

func testKey(t *testing.T, name string) (ed25519.PrivateKey, *jcs.Object) {
	t.Helper()
	for _, k := range objects(t, arr(t, load(t, "keyset/test-keys.json"), "keys")) {
		if str(t, k, "name") == name {
			seed, err := hex.DecodeString(str(t, k, "seed_hex"))
			if err != nil {
				t.Fatal(err)
			}
			return ed25519.NewKeyFromSeed(seed), k
		}
	}
	t.Fatalf("no test key %q", name)
	return nil, nil
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// --- handlers: one per vector file --------------------------------------------

// counts records passing vectors per group, reported at the end.
var counts = map[string]int{}

func pass(group string) { counts[group]++ }

// skip records a vector this module cannot decide (with the stated reason) and
// skips it visibly; it is never counted as a pass.
func skip(t *testing.T, reason string) {
	t.Helper()
	counts["SKIPPED "+reason]++
	t.Skip(reason)
}

// pipeFields reads a ward-pipe-v0.1 input tuple ({prevChainHash, chainId, seq,
// wardEntryId, timestamp, sourceKind, sourceId, payloadHash}).
func pipeFields(t *testing.T, o *jcs.Object, version, issuer string) chain.Fields {
	t.Helper()
	return chain.Fields{
		WardVersion: version, WardEntryID: str(t, o, "wardEntryId"), ChainID: str(t, o, "chainId"),
		Seq: int64(get(t, o, "seq").(float64)), WitnessedAt: str(t, o, "timestamp"), SourceKind: str(t, o, "sourceKind"),
		SourceID: str(t, o, "sourceId"), PayloadHash: str(t, o, "payloadHash"), PrevChainHash: str(t, o, "prevChainHash"), IssuerID: issuer,
	}
}

// withoutMessage drops details.message (free text; status, reason and every
// other detail member are compared exactly).
func withoutMessage(r *jcs.Object) *jcs.Object {
	out := &jcs.Object{}
	for _, m := range r.Members {
		if name, _ := m.Key.GoString(); name == "details" {
			if d, ok := jcs.AsObject(m.Value); ok {
				m = jcs.Member{Key: m.Key, Value: d.Without("message")}
			}
		}
		out.Members = append(out.Members, m)
	}
	return out
}

func nonLatin1(s string) bool {
	for _, r := range s {
		if r > 0xff {
			return true
		}
	}
	return false
}

type handler struct {
	re  *regexp.Regexp
	run func(t *testing.T, rel string)
}

var handlers = []handler{
	{regexp.MustCompile(`^canon/jcs/.+\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		if p := str(t, f, "profile"); p != "jcs-rfc8785" {
			t.Fatalf("profile %q", p)
		}
		for _, v := range objects(t, arr(t, f, "vectors")) {
			v := v
			t.Run(str(t, v, "name"), func(t *testing.T) {
				got := runJcs(t, v)
				want := expectedJcs(t, obj(t, v, "jcs"))
				if got != want {
					t.Fatalf("plain RFC 8785:\n got  %+v\n want %+v", got, want)
				}
				// The producer expectation: where the producer accepts, the bytes are the
				// plain JCS bytes unchanged; where it refuses for a plain-JCS reason, plain
				// JCS refuses with the same code. NON_NFC is a producer-only rule that this
				// verify-only module does not implement (no Unicode normalisation in the Go
				// standard library); for those vectors plain JCS must accept (asserted above
				// against the recorded jcs.output).
				prod := obj(t, v, "producer")
				if r, ok := prod.Get("reject"); ok {
					code, _ := jcs.AsString(r)
					if code == "NON_NFC" {
						if want.Reject != "" {
							t.Fatalf("NON_NFC producer vector whose plain JCS also rejects (%s)", want.Reject)
						}
						pass("canon/jcs producer NON_NFC (plain JCS accepted, producer rule not ported)")
					} else if got.Reject != code {
						t.Fatalf("producer reject %s, plain JCS gave %+v", code, got)
					}
				}
				pass("canon/jcs")
			})
		}
	}},
	{regexp.MustCompile(`^canon/legacy/ward-pipe-v0\.1\.json$`), func(t *testing.T, rel string) {
		// Every recorded hash is recomputed from its inputs: genesis (SPEC 4.3), the
		// ward-pipe-v0.1 pipe chain hash (SPEC Appendix A), payload canonicals under
		// ward-canon-1, and both sides of each delimiter-injection pair under v0.1
		// (must collide) and the v0.2 hash body (must match the recorded ward-sdk
		// chainHashV2 values and differ).
		f := load(t, rel)
		// pass only counts a vector when nothing has failed so far in this file.
		passIf := func(group string) {
			if !t.Failed() {
				pass(group)
			}
		}
		for _, g := range objects(t, arr(t, f, "genesis")) {
			if sha256hex(str(t, g, "preimage")) != str(t, g, "genesis_hash") {
				t.Errorf("genesis preimage %s", str(t, g, "chain_id"))
			}
			if chain.GenesisHash(str(t, g, "chain_id")) != str(t, g, "genesis_hash") {
				t.Errorf("genesis %s", str(t, g, "chain_id"))
			}
			passIf("canon/legacy ward-pipe-v0.1 genesis")
		}
		for _, p := range objects(t, arr(t, f, "payloads")) {
			if sha256hex(str(t, p, "canonical")) != str(t, p, "payload_hash") {
				t.Errorf("payload %s", str(t, p, "name"))
			}
			// The captured payloads hold only ASCII strings, nulls and objects, where
			// crypto.js canonicalize and ward-canon-1 agree byte for byte.
			b, err := wardcanon.Canonicalize(get(t, p, "input"))
			if err != nil || string(b) != str(t, p, "canonical") {
				t.Errorf("payload %s: ward-canon-1 gives %q (%v)", str(t, p, "name"), b, err)
			}
			passIf("canon/legacy ward-pipe-v0.1 payload (ward-canon-1 agrees)")
		}
		entries := append(arr(t, obj(t, f, "chain"), "entries"), arr(t, f, "entries")...)
		for _, e := range objects(t, entries) {
			if sha256hex(str(t, e, "preimage")) != str(t, e, "chain_hash") {
				t.Errorf("chain entry preimage %s", str(t, e, "name"))
			}
			if got := chain.HashV01(pipeFields(t, obj(t, e, "input"), "0.1", "")); got != str(t, e, "chain_hash") {
				t.Errorf("chain entry %s: v0.1 hash %s", str(t, e, "name"), got)
			}
			passIf("canon/legacy ward-pipe-v0.1 chain hash")
		}
		for _, d := range objects(t, arr(t, f, "delimiter_injection")) {
			name := str(t, d, "name")
			v01, v02 := obj(t, d, "v0_1"), obj(t, d, "v0_2_ward_canon_1")
			issuer := str(t, obj(t, v02, "extra_fields"), "issuer_id")
			ta, tb := obj(t, d, "tuple_a"), obj(t, d, "tuple_b")
			ha, hb := chain.HashV01(pipeFields(t, ta, "0.1", "")), chain.HashV01(pipeFields(t, tb, "0.1", ""))
			if ha != str(t, v01, "chain_hash_a") || hb != str(t, v01, "chain_hash_b") || ha != hb {
				t.Errorf("%s: v0.1 hashes %s %s do not collide as recorded", name, ha, hb)
			}
			a2, errA := chain.HashV02(pipeFields(t, ta, "0.2", issuer))
			b2, errB := chain.HashV02(pipeFields(t, tb, "0.2", issuer))
			if errA != nil || errB != nil || a2 != str(t, v02, "chain_hash_a") || b2 != str(t, v02, "chain_hash_b") || a2 == b2 {
				t.Errorf("%s: v0.2 hashes %s %s (%v %v) not as recorded", name, a2, b2, errA, errB)
			}
			passIf("canon/legacy ward-pipe-v0.1 delimiter-injection pair (v0.1 collides, v0.2 differs)")
		}
	}},
	{regexp.MustCompile(`^canon/ward-canon-1/cases\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		if p := str(t, f, "profile"); p != "ward-canon-1" {
			t.Fatalf("profile %q", p)
		}
		// The Go NFC table must be exactly the one derived from String.prototype.normalize.
		tables := obj(t, f, "nfc_tables")
		if r := arr(t, tables, "nfc_safe_range"); len(r) != 2 || r[0].(float64) != 0 || r[1].(float64) != 255 {
			t.Fatalf("nfc_safe_range moved: %v", r)
		}
		var want [][3]rune
		for _, p := range arr(t, tables, "latin1_nfd_pairs") {
			a, _ := jcs.AsArray(p)
			want = append(want, [3]rune{rune(a[0].(float64)), rune(a[1].(float64)), rune(a[2].(float64))})
		}
		if !reflect.DeepEqual(want, wardcanon.Latin1NFDPairs) {
			t.Fatalf("wardcanon.Latin1NFDPairs differs from nfc_tables.latin1_nfd_pairs")
		}
		for _, v := range objects(t, arr(t, f, "vectors")) {
			v := v
			t.Run(str(t, v, "name"), func(t *testing.T) {
				var value jcs.Value
				var got jcsResult
				if text, ok := v.Get("input_json_text"); ok {
					var err error
					if value, err = jcs.Parse(text.(jcs.String)); err != nil {
						got = jcsResult{Reject: err.(*jcs.Error).Code}
					}
				} else {
					value = untag(t, get(t, v, "input"))
				}
				if got.Reject == "" {
					b, err := wardcanon.Canonicalize(value)
					if err != nil {
						got = jcsResult{Reject: err.(*wardcanon.Error).Code}
					} else {
						got = jcsResult{Output: string(b), UTF8Hex: hex.EncodeToString(b)}
					}
				}
				exp := obj(t, v, "expect")
				want := expectedJcs(t, exp)
				if _, ok := v.Get("nfc_undecidable"); ok {
					// One undecidable code point makes the whole string undecidable; Go needs
					// nothing injected. Exact result, no skip.
					if wantGo := expectedJcs(t, obj(t, obj(t, obj(t, v, "nfc_undecidable"), "expected_by_verifier"), "go")); got != wantGo {
						t.Fatalf("NFC precedence: got %+v want %+v", got, wantGo)
					}
					pass("canon/ward-canon-1 nfc-undecidable")
					return
				}
				if got == want {
					if want.Reject == "" && sha256hex(got.Output) != str(t, exp, "sha256") {
						t.Fatal("sha256 differs")
					}
					pass("canon/ward-canon-1")
					return
				}
				// The one permitted difference: an NFC decision outside U+0000..U+00FF,
				// which needs Unicode data this module does not have. It must refuse
				// (never accept), the expectation must be an accept or NON_NFC, and for
				// an accept the bytes with the NFC rule skipped must still be exact.
				outside, _ := get(t, v, "outside_latin1").(bool)
				if got.Reject != wardcanon.NFCUnverifiable || !outside || (want.Reject != "" && want.Reject != wardcanon.NonNFC) {
					t.Fatalf("got %+v want %+v", got, want)
				}
				if want.Reject == "" {
					b, err := wardcanon.Encode(value, false)
					if err != nil || hex.EncodeToString(b) != want.UTF8Hex {
						t.Fatalf("bytes with the NFC rule skipped differ: %q (%v)", b, err)
					}
				}
				skip(t, "canon/ward-canon-1 NFC undecidable outside Latin-1 (refused as NFC_UNVERIFIABLE, expected "+map[bool]string{true: "accept", false: want.Reject}[want.Reject == ""]+")")
			})
		}
	}},
	{regexp.MustCompile(`^chain/cases\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		undecidable := 0
		for _, v := range objects(t, arr(t, f, "vectors")) {
			if _, ok := v.Get("nfc_undecidable"); ok {
				undecidable++
			}
		}
		// The NFC precedence vectors (decided failures dominate, else NFC_UNVERIFIABLE) must be present.
		if undecidable < 3 {
			t.Fatalf("chain/cases.json holds %d nfc_undecidable vectors, want at least 3", undecidable)
		}
		for _, v := range objects(t, arr(t, f, "vectors")) {
			v := v
			t.Run(str(t, v, "name"), func(t *testing.T) {
				in := obj(t, v, "input")
				opts := chain.Options{RequireSignatures: get(t, in, "require_signatures").(bool)}
				if tips, ok := jcs.AsArray(get(t, in, "tips")); ok {
					opts.Tips = tips
				}
				if pemText, ok := jcs.AsString(get(t, in, "public_key_pem")); ok {
					blk, _ := pem.Decode([]byte(pemText))
					if blk == nil {
						t.Fatal("public_key_pem is not PEM")
					}
					k, err := x509.ParsePKIXPublicKey(blk.Bytes)
					pub, isEd := k.(ed25519.PublicKey)
					if err != nil || !isEd {
						t.Fatalf("public_key_pem: %v", err)
					}
					if base64.RawURLEncoding.EncodeToString(pub) != str(t, in, "public_key") {
						t.Fatal("public_key_pem and public_key differ")
					}
					opts.PublicKey = pub
				}
				if id, ok := jcs.AsString(get(t, in, "expected_key_id")); ok {
					opts.ExpectedKeyID = &id
				}
				entries, _ := jcs.AsArray(get(t, in, "entries"))
				r := chain.Verify(str(t, in, "chain_id"), entries, opts)
				exp := obj(t, v, "expected")
				if _, ok := v.Get("nfc_undecidable"); ok {
					// Go needs nothing injected: every code point the vector names lies outside
					// U+0000..U+00FF, which this verifier can never decide. Exact result, no skip.
					want, _ := jcs.Canonicalize(withoutMessage(obj(t, obj(t, obj(t, v, "nfc_undecidable"), "expected_by_verifier"), "go")))
					got, _ := jcs.Canonicalize(withoutMessage(r.JSON()))
					if string(got) != string(want) {
						t.Fatalf("NFC precedence\n got  %s\n want %s", got, want)
					}
					pass("chain nfc-undecidable precedence")
					return
				}
				if r.Status == chain.Unverifiable {
					// Permitted only where an NFC decision needs Unicode data: the chain
					// holds a string outside Latin-1 and the reference either accepted it
					// or rejected it as not NFC.
					es, _ := jcs.Canonicalize(get(t, in, "entries"))
					st := str(t, exp, "status")
					nfcReject := st == chain.Broken && str(t, exp, "reason") == "SCHEMA_INVALID" && str(t, obj(t, exp, "details"), "rule") == "nfc-well-formed"
					if r.Reason != wardcanon.NFCUnverifiable || !nonLatin1(string(es)) || !(st == chain.Intact || st == chain.Partial || nfcReject) {
						t.Fatalf("UNVERIFIABLE (%s) where the reference says %s", r.Reason, st)
					}
					skip(t, "chain NFC undecidable outside Latin-1 (UNVERIFIABLE, expected "+st+")")
					return
				}
				got, _ := jcs.Canonicalize(withoutMessage(r.JSON()))
				want, _ := jcs.Canonicalize(withoutMessage(exp))
				if string(got) != string(want) {
					t.Fatalf("\n got  %s\n want %s", got, want)
				}
				pass("chain")
			})
		}
	}},
	{regexp.MustCompile(`^canon/legacy/(quox-sortkeys-v1|volt-canonical-src|volt-sdk-canonical)\.json$`), func(t *testing.T, rel string) {
		// quox-sortkeys-v1 is frozen verify-only and not implemented here (nor in ward-sdk or
		// quoxproof yet): the Go verifier dispatches jcs-rfc8785 only and answers any other
		// canon CANON_UNKNOWN. The file must still parse and hold vectors.
		if len(arr(t, load(t, rel), "vectors")) == 0 {
			t.Fatal("no vectors")
		}
		t.Logf("%s: byte-exact legacy vectors not implemented in the Go verifier", rel)
	}},
	{regexp.MustCompile(`^keyset/test-keys\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		if !strings.Contains(str(t, f, "warning"), "TEST KEYS ONLY") {
			t.Fatal("test keys not marked TEST KEYS ONLY")
		}
		for _, k := range objects(t, arr(t, f, "keys")) {
			seed, _ := hex.DecodeString(str(t, k, "seed_hex"))
			pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
			if base64.RawURLEncoding.EncodeToString(pub) != str(t, k, "public_key") {
				t.Errorf("%s: public key does not re-derive", str(t, k, "name"))
			}
			if hex.EncodeToString(pub[:8]) != str(t, k, "key_id") {
				t.Errorf("%s: key_id does not re-derive", str(t, k, "name"))
			}
		}
	}},
	{regexp.MustCompile(`^keyset/keyset-valid\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		roots := keyset.PinnedKeysFromValue(get(t, f, "pinned_roots"))
		ks, err := keyset.Verify(get(t, f, "keyset"), roots, nil)
		if err != nil {
			t.Fatalf("valid key set: %v", err)
		}
		if seq := get(t, obj(t, f, "keyset"), "seq").(float64); ks.Seq != seq {
			t.Fatalf("seq %v want %v", ks.Seq, seq)
		}
		b, err := keyset.SignedBytes(obj(t, f, "keyset"))
		if err != nil || hex.EncodeToString(b) != str(t, f, "signed_bytes_hex") {
			t.Fatalf("signed bytes differ (%v)", err)
		}
		higher := ks.Seq + 1
		_, err = keyset.Verify(get(t, f, "keyset"), roots, &higher)
		if ke, ok := err.(*keyset.Error); !ok || ke.Code != keyset.Rollback {
			t.Fatalf("want KEYSET_ROLLBACK, got %v", err)
		}
	}},
	// keyset/root-rotation-cases.json (every pinned root must sign) has the same shape and rule engine.
	{regexp.MustCompile(`^keyset/(cases|root-rotation-cases)\.json$`), func(t *testing.T, rel string) {
		for _, v := range objects(t, arr(t, load(t, rel), "vectors")) {
			v := v
			t.Run(str(t, v, "name"), func(t *testing.T) {
				got, want := summarise(runKeysetCase(t, v)), expected(t, v)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("got %+v want %+v", got, want)
				}
				pass("keyset")
			})
		}
	}},
	{regexp.MustCompile(`^envelope/cases\.json$`), func(t *testing.T, rel string) {
		f := load(t, rel)
		vectors := objects(t, arr(t, f, "vectors"))
		for _, v := range vectors {
			v := v
			t.Run(str(t, v, "name"), func(t *testing.T) {
				got, want := summarise(runEnvelopeCase(t, v)), expected(t, v)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("got %+v want %+v", got, want)
				}
				pass("envelope")
			})
		}
		// The CBOR encoder and JCS must reproduce the VALID vectors byte for byte.
		priv, active := testKey(t, "active")
		payload, err := jcs.Canonicalize(get(t, f, "message"))
		if err != nil || hex.EncodeToString(payload) != str(t, f, "message_jcs_hex") {
			t.Fatalf("message JCS differs (%v)", err)
		}
		for _, v := range vectors {
			env := obj(t, obj(t, v, "inputs"), "envelope")
			switch str(t, v, "name") {
			case "COSE_VALID":
				kid, _ := hex.DecodeString(str(t, active, "key_id"))
				prot, err := cose.Encode(&cose.Map{Entries: []cose.Entry{
					{Key: cose.Int(1), Value: cose.Int(-8)},
					{Key: cose.Int(3), Value: cose.Text(str(t, f, "content_type"))},
					{Key: cose.Int(4), Value: cose.Bytes(kid)},
					{Key: cose.Text("canon"), Value: cose.Text("jcs-rfc8785")},
				}})
				if err != nil {
					t.Fatal(err)
				}
				sig := ed25519.Sign(priv, cose.SigStructure(prot, payload))
				full, err := cose.Encode(cose.Tag{Number: 18, Value: cose.Array{cose.Bytes(prot), &cose.Map{}, cose.Bytes(payload), cose.Bytes(sig)}})
				if err != nil || hex.EncodeToString(full) != str(t, env, "cose_hex") {
					t.Errorf("COSE_VALID not reproduced (%v)", err)
				}
			case "JSON_VALID":
				sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
				if want := str(t, obj(t, obj(t, env, "json"), "signature"), "sig"); sig != want {
					t.Errorf("JSON_VALID signature not reproduced")
				}
			}
		}
	}},
	{regexp.MustCompile(`^README\.md$`), func(t *testing.T, rel string) {
		b, err := os.ReadFile(filepath.Join(vectorsDir(t), rel))
		if err != nil || !strings.Contains(string(b), "Trust vectors") {
			t.Fatal("README missing or not the trust vectors README")
		}
	}},
}

// vectorFiles lists every file under vectors/trust except the generator tools.
func vectorFiles(t *testing.T) []string {
	t.Helper()
	root := vectorsDir(t)
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "tools" {
				return filepath.SkipDir
			}
			return nil
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	if len(out) == 0 {
		t.Fatal("no vector files found")
	}
	return out
}

func TestTrustVectors(t *testing.T) {
	files := vectorFiles(t)
	for _, rel := range files {
		var h *handler
		for i := range handlers {
			if handlers[i].re.MatchString(rel) {
				h = &handlers[i]
				break
			}
		}
		if h == nil {
			t.Errorf("vector file %s has no handler", rel)
			continue
		}
		rel := rel
		t.Run(rel, func(t *testing.T) { h.run(t, rel) })
	}
	groups := make([]string, 0, len(counts))
	for g := range counts {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		if reason, isSkip := strings.CutPrefix(g, "SKIPPED "); isSkip {
			t.Logf("SKIP %-80s %d", reason, counts[g])
			continue
		}
		t.Logf("PASS %-80s %d", g, counts[g])
	}
}
