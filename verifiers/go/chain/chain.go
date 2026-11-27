// Package chain verifies WARD chains: genesis (SPEC 4.3), the per-entry
// chain hash dispatched on ward_version (SPEC 16.1: "0.1" is ward-pipe-v0.1,
// SPEC Appendix A; "0.2" is the ward-canon-1 hash body, SPEC 4.4), linkage,
// seq continuity, source uniqueness and tips (VERIFICATION.md section 3).
//
// It mirrors the ward-sdk reference walker (src/verify.ts verifyChain) step
// for step, so that the shared vectors in vectors/trust/chain give identical
// status, reason, details and warnings. Recorded as is, from the reference:
//
//   - Step 0 (well-formedness) runs over every entry before anything else.
//     For ward_version "0.1" entries the NFC / well-formed-Unicode rule and
//     the "::" prohibition are warnings, not SCHEMA_INVALID (SPEC Appendix A);
//     they are listed first in an INTACT result's warnings.
//   - The v0.1 hash uses the chain_id the walker was given; the v0.2 hash uses
//     the entry's own chain_id.
//
// One difference, from the Go standard library having no Unicode
// normalisation (see package wardcanon): an NFC decision outside
// U+0000..U+00FF is undecidable here. Such a string never yields INTACT. If
// the rest of the walk finds a definite failure that is reported (BROKEN;
// its reason may differ from a verifier with full Unicode data when the
// undecided string was in fact not NFC), otherwise the result is status
// UNVERIFIABLE, reason NFC_UNVERIFIABLE.
//
// Tip signatures: either a public key the deployment resolved out of band
// (Options.PublicKey, the ward-sdk behaviour), or a key set
// (Options.Keyset): the tip's key_id is resolved through package keyset and
// decided by the TRUST-LAYER P1 rule engine (package verify) with purpose
// "ward-tip", the tip_chain_hash text as signed bytes and created_at as the
// claimed time.
//
// Standard library only.
package chain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/keyset"
	"github.com/quoxai/ward/verifiers/go/verify"
	"github.com/quoxai/ward/verifiers/go/wardcanon"
)

// Versions (SPEC 16.1).
const (
	CurrentVersion = "0.2"
	LegacyVersion  = "0.1"
)

// Statuses. UNVERIFIABLE is this verifier's own (see the package comment).
const (
	Intact       = "INTACT"
	Broken       = "BROKEN"
	Partial      = "PARTIAL"
	Unverifiable = "UNVERIFIABLE"
)

// TipPurpose is the key purpose a key set must list for a tip signing key.
const TipPurpose = "ward-tip"

// SourceKinds is the SPEC 9 enum.
var SourceKinds = []string{"AEE", "AOCL", "VOLT", "WARD", "EXTERNAL"}

// Fields are the committed entry fields (SPEC 6.1 minus chain_hash).
type Fields struct {
	WardVersion   string
	WardEntryID   string
	ChainID       string
	Seq           int64
	WitnessedAt   string
	SourceKind    string
	SourceID      string
	PayloadHash   string
	PrevChainHash string
	IssuerID      string
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// GenesisHash is SHA-256("WARD-GENESIS|" + chain_id), lowercase hex (SPEC 4.3).
func GenesisHash(chainID string) string { return sha256Hex([]byte("WARD-GENESIS|" + chainID)) }

// HashV01 is the ward-pipe-v0.1 chain hash (SPEC Appendix A): SHA-256 of
// prev | chain_id | seq | ward_entry_id | witnessed_at | source_kind |
// source_id | payload_hash. issuer_id and ward_version are not committed.
// Deprecated by design (delimiter injection); verify only.
func HashV01(f Fields) string {
	return sha256Hex([]byte(strings.Join([]string{
		f.PrevChainHash, f.ChainID, strconv.FormatInt(f.Seq, 10), f.WardEntryID,
		f.WitnessedAt, f.SourceKind, f.SourceID, f.PayloadHash,
	}, "|")))
}

func (f Fields) body() *jcs.Object {
	s := func(name, v string) jcs.Member { return jcs.Member{Key: jcs.Str(name), Value: jcs.Str(v)} }
	return &jcs.Object{Members: []jcs.Member{
		s("chain_id", f.ChainID), s("issuer_id", f.IssuerID), s("payload_hash", f.PayloadHash),
		s("prev_chain_hash", f.PrevChainHash), {Key: jcs.Str("seq"), Value: float64(f.Seq)},
		s("source_id", f.SourceID), s("source_kind", f.SourceKind), s("ward_entry_id", f.WardEntryID),
		s("ward_version", f.WardVersion), s("witnessed_at", f.WitnessedAt),
	}}
}

// HashV02 is the WARD v0.2 chain hash (SPEC 4.4): SHA-256 of the
// ward-canon-1 bytes of the 10-member hash body. Errors are *wardcanon.Error
// (NON_NFC, NFC_UNVERIFIABLE, INTEGER_RANGE).
func HashV02(f Fields) (string, error) {
	b, err := wardcanon.Canonicalize(f.body())
	if err != nil {
		return "", err
	}
	return sha256Hex(b), nil
}

// KeysetTrust resolves tip keys through a key set (package keyset) and the
// P1 rule engine (package verify).
type KeysetTrust struct {
	Context verify.Context
}

// Options are the verification inputs beyond the entries (ward-sdk VerifyOptions).
type Options struct {
	// Tips are ward_tip objects (SPEC 8); nil for none.
	Tips []jcs.Value
	// PublicKey verifies tip signatures (deployment-resolved key, ward-sdk publicKey).
	PublicKey ed25519.PublicKey
	// ExpectedKeyID binds the tips' key_id out of band; when nil and PublicKey
	// is set, it is hex(PublicKey[0:8]) (ward-sdk deriveKeyId).
	ExpectedKeyID *string
	// Keyset resolves tip keys through a key set instead of PublicKey.
	Keyset *KeysetTrust
	// RequireSignatures makes an unsigned tip, or a run verifying no signature, BROKEN (SIGNATURE_REQUIRED).
	RequireSignatures bool
}

// Detail is one details member; a nil Value is JSON null, Absent drops it
// (a JS undefined).
type Detail struct {
	Key    string
	Value  jcs.Value
	Absent bool
}

// Result is a ward_verification_result (VERIFICATION.md section 4).
type Result struct {
	Status  string
	ChainID string
	// BROKEN, PARTIAL, UNVERIFIABLE:
	Reason  string
	Details []Detail
	// INTACT:
	WardVersion        jcs.Value
	EntryCount         int
	HeadSeq            jcs.Value
	HeadChainHash      jcs.Value
	TipsVerified       int
	SignaturesVerified int
	Warnings           []string
}

// JSON renders the result in the ward-sdk shape.
func (r Result) JSON() *jcs.Object {
	o := &jcs.Object{}
	add := func(k string, v jcs.Value) { o.Members = append(o.Members, jcs.Member{Key: jcs.Str(k), Value: v}) }
	add("status", jcs.Str(r.Status))
	add("chain_id", jcs.Str(r.ChainID))
	if r.Status == Intact {
		add("ward_version", r.WardVersion)
		add("entry_count", float64(r.EntryCount))
		add("head_seq", r.HeadSeq)
		add("head_chain_hash", r.HeadChainHash)
		add("genesis_verified", true)
		add("tips_verified", float64(r.TipsVerified))
		add("signatures_verified", float64(r.SignaturesVerified))
		ws := make([]jcs.Value, 0, len(r.Warnings))
		for _, w := range r.Warnings {
			ws = append(ws, jcs.Str(w))
		}
		add("warnings", ws)
		return o
	}
	add("reason", jcs.Str(r.Reason))
	d := &jcs.Object{}
	for _, m := range r.Details {
		if !m.Absent {
			d.Members = append(d.Members, jcs.Member{Key: jcs.Str(m.Key), Value: m.Value})
		}
	}
	add("details", d)
	return o
}

// --- JS-compatible value helpers --------------------------------------------

type entry struct{ o *jcs.Object }

// get returns a member and whether it is present (absent is a JS undefined).
func (e entry) get(name string) (jcs.Value, bool) {
	if e.o == nil {
		return nil, false
	}
	return e.o.Get(name)
}

func (e entry) str(name string) (jcs.String, bool) {
	v, _ := e.get(name)
	s, ok := v.(jcs.String)
	return s, ok
}

// detail is a details member holding the raw entry value (dropped when absent).
func (e entry) detail(key, name string) Detail {
	v, ok := e.get(name)
	return Detail{Key: key, Value: v, Absent: !ok}
}

// jsUTF8 is Buffer.from(s, 'utf8'): an unpaired surrogate becomes U+FFFD.
func jsUTF8(s jcs.String) string { return string(utf16.Decode(s)) }

// jsEqual is JavaScript === on JSON values (objects and arrays never equal).
func jsEqual(a, b jcs.Value, aPresent, bPresent bool) bool {
	if !aPresent || !bPresent {
		return aPresent == bPresent
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case jcs.String:
		y, ok := b.(jcs.String)
		return ok && x.Equal(y)
	}
	return false
}

// jsString is JavaScript String(v) for a JSON value, as used in template literals.
func jsString(v jcs.Value, present bool) string {
	if !present {
		return "undefined"
	}
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case float64:
		s, err := jcs.FormatNumber(x)
		if err != nil {
			if math.IsNaN(x) {
				return "NaN"
			}
			if x > 0 {
				return "Infinity"
			}
			return "-Infinity"
		}
		return s
	case jcs.String:
		return jsUTF8(x)
	case []jcs.Value:
		parts := make([]string, len(x))
		for i, el := range x {
			if el != nil {
				parts[i] = jsString(el, true)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// jsTruthy is JavaScript truthiness for a JSON value.
func jsTruthy(v jcs.Value, present bool) bool {
	if !present {
		return false
	}
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case jcs.String:
		return len(x) > 0
	}
	return true
}

// nodeBase64 is Buffer.from(s, 'base64'): both alphabets, other characters
// skipped, decoding stops at the first '=', trailing partial bits dropped.
func nodeBase64(s string) []byte {
	var out []byte
	var acc uint32
	bits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		var v byte
		switch {
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a' + 26
		case c >= '0' && c <= '9':
			v = c - '0' + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		case c == '=':
			return out
		default:
			continue
		}
		acc = acc<<6 | uint32(v)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	return out
}

// --- Step 0 -------------------------------------------------------------------

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

var hashBodyStringFields = []string{
	"ward_version", "ward_entry_id", "chain_id", "witnessed_at", "source_kind",
	"source_id", "payload_hash", "prev_chain_hash", "issuer_id",
}

type step0 struct {
	field, rule, message string
}

// wellFormedness is ward-sdk validateEntryWellFormedness. undecided names the
// first hash-body field whose NFC could not be decided (only reported when
// nothing definite fails). For a ward_version "0.1" entry the "::" and NFC /
// well-formed rules append to warnings instead of failing (SPEC Appendix A).
func wellFormedness(e entry, warnings *[]string) (fail *step0, undecided string) {
	for _, f := range hashBodyStringFields {
		v, present := e.get(f)
		if present && v == nil {
			return &step0{f, "no-null-hash-body-member", f + " is null"}, ""
		}
		if s, ok := v.(jcs.String); !ok || len(s) == 0 {
			return &step0{f, "required-field", f + " is missing or not a non-empty string"}, ""
		}
	}
	seqV, seqPresent := e.get("seq")
	seq, isNum := seqV.(float64)
	if !isNum || seq != math.Trunc(seq) || math.IsInf(seq, 0) || seq < 1 || seq > wardcanon.MaxSafeInteger {
		return &step0{"seq", "seq-range", "seq must be an integer in [1, 2^53 - 1], got " + jsString(seqV, seqPresent)}, ""
	}
	for _, f := range []string{"payload_hash", "prev_chain_hash", "chain_hash"} {
		s, ok := e.str(f)
		if !ok || !hex64.MatchString(jsUTF8(s)) {
			return &step0{f, "hex64", f + " must be 64-char lowercase hex"}, ""
		}
	}
	kind, _ := e.str("source_kind")
	known := false
	for _, k := range SourceKinds {
		if jsUTF8(kind) == k {
			known = true
		}
	}
	if !known {
		return &step0{"source_kind", "enum", "unrecognized source_kind: " + jsUTF8(kind)}, ""
	}
	version, _ := e.str("ward_version")
	legacy := jsUTF8(version) == LegacyVersion
	seqText := jsString(seqV, true)
	if cid, _ := e.str("chain_id"); strings.Contains(jsUTF8(cid), "::") {
		if !legacy {
			return &step0{"chain_id", "reserved-delimiter", `chain_id MUST NOT contain "::" (SPEC §5.2)`}, ""
		}
		*warnings = append(*warnings, "entry seq "+seqText+` is ward_version 0.1 and its chain_id contains the reserved "::"; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID, and meta-chain references to this chain are ambiguous to parse (SPEC Appendix A)`)
	}
	notNFC := func(f string) *step0 {
		if !legacy {
			return &step0{f, "nfc-well-formed", f + " is not well-formed Unicode in NFC (WARD-CANON-1 rule 3)"}
		}
		*warnings = append(*warnings, "entry seq "+seqText+" is ward_version 0.1 and its "+f+" is not well-formed Unicode in NFC; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID (SPEC Appendix A)")
		return nil
	}
	for _, f := range hashBodyStringFields {
		s, _ := e.str(f)
		if _, wf := s.GoString(); !wf {
			if r := notNFC(f); r != nil {
				return r, ""
			}
			continue
		}
		switch wardcanon.CheckNFC(s) {
		case wardcanon.NotNFC:
			if r := notNFC(f); r != nil {
				return r, ""
			}
		case wardcanon.Unknown:
			if undecided == "" {
				undecided = f
			}
		}
	}
	return nil, undecided
}

func (e entry) fields(chainID string, legacy bool) Fields {
	g := func(n string) string { s, _ := e.str(n); return jsUTF8(s) }
	seq, _ := e.get("seq")
	f := Fields{
		WardVersion: g("ward_version"), WardEntryID: g("ward_entry_id"), ChainID: g("chain_id"), Seq: int64(seq.(float64)),
		WitnessedAt: g("witnessed_at"), SourceKind: g("source_kind"), SourceID: g("source_id"), PayloadHash: g("payload_hash"),
		PrevChainHash: g("prev_chain_hash"), IssuerID: g("issuer_id"),
	}
	if legacy {
		f.ChainID = chainID
	}
	return f
}

// --- the walk -----------------------------------------------------------------

// Verify walks a chain whose entries are ordered by seq. An empty chain is
// INTACT with head = genesis (as ward-sdk). Entries that are not JSON objects
// fail Step 0 like an object with every field missing.
func Verify(chainID string, entries []jcs.Value, opts Options) Result {
	genesis := GenesisHash(chainID)
	broken := func(reason string, d ...Detail) Result {
		return Result{Status: Broken, ChainID: chainID, Reason: reason, Details: d}
	}
	if len(entries) == 0 {
		return Result{Status: Intact, ChainID: chainID, WardVersion: jcs.Str(CurrentVersion), EntryCount: 0, HeadSeq: float64(0),
			HeadChainHash: jcs.Str(genesis), Warnings: []string{}}
	}
	es := make([]entry, len(entries))
	for i, v := range entries {
		o, _ := jcs.AsObject(v)
		es[i] = entry{o}
	}

	// Step 0: every entry, before anything else.
	var undecided []Detail
	legacyWarnings := []string{}
	for _, e := range es {
		f, u := wellFormedness(e, &legacyWarnings)
		if f != nil {
			return broken("SCHEMA_INVALID", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
				Detail{Key: "field", Value: jcs.Str(f.field)}, Detail{Key: "rule", Value: jcs.Str(f.rule)}, Detail{Key: "message", Value: jcs.Str(f.message)})
		}
		if u != "" && undecided == nil {
			undecided = []Detail{e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"), {Key: "field", Value: jcs.Str(u)},
				{Key: "message", Value: jcs.Str(u + " is outside U+0000..U+00FF: NFC cannot be decided without Unicode normalisation data")}}
		}
	}
	r := walk(chainID, genesis, es, opts, broken, legacyWarnings)
	if undecided != nil && r.Status != Broken {
		return Result{Status: Unverifiable, ChainID: chainID, Reason: wardcanon.NFCUnverifiable, Details: undecided}
	}
	return r
}

func walk(chainID, genesis string, es []entry, opts Options, broken func(string, ...Detail) Result, legacyWarnings []string) Result {
	seqOf := func(e entry) float64 { v, _ := e.get("seq"); return v.(float64) }
	strOf := func(e entry, n string) string { s, _ := e.str(n); return jsUTF8(s) }
	jstr := func(s string) jcs.Value { return jcs.Str(s) }

	// Step 1: genesis. A first entry with seq > 1 (Step 0 proved seq is an
	// integer >= 1) is an exported window: walked from its own start, which
	// is unanchored, so the best it reaches is PARTIAL WINDOWED; a decided
	// failure inside it is still BROKEN.
	first := es[0]
	firstSeq := seqOf(first)
	windowed := firstSeq > 1
	if !windowed && strOf(first, "prev_chain_hash") != genesis {
		return broken("GENESIS_MISMATCH", Detail{Key: "expected", Value: jstr(genesis)}, first.detail("found", "prev_chain_hash"))
	}

	// Steps 2 to 4.
	type src struct{ kind, id string }
	seen := map[src]bool{}
	prev := genesis
	if windowed {
		prev = strOf(first, "prev_chain_hash")
	}
	warnings := append([]string{}, legacyWarnings...)
	sawCurrent := false
	for i, e := range es {
		if seqOf(e) != firstSeq+float64(i) {
			return broken("SEQ_INVALID", Detail{Key: "expected_seq", Value: firstSeq + float64(i)}, e.detail("found_seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"))
		}
		if strOf(e, "prev_chain_hash") != prev {
			return broken("CHAIN_LINK_BROKEN", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
				Detail{Key: "expected_prev", Value: jstr(prev)}, e.detail("found_prev", "prev_chain_hash"))
		}
		var computed string
		switch version := strOf(e, "ward_version"); version {
		case CurrentVersion:
			sawCurrent = true
			b, err := wardcanon.Encode(e.fields(chainID, false).body(), false) // NFC was decided in Step 0
			if err != nil {
				return broken("SCHEMA_INVALID", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
					Detail{Key: "message", Value: jstr(err.Error())})
			}
			computed = sha256Hex(b)
		case LegacyVersion:
			if sawCurrent {
				return broken("VERSION_DOWNGRADE", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
					Detail{Key: "message", Value: jstr(`entry declares ward_version "0.1" after a "0.2" entry earlier in the chain`)})
			}
			computed = HashV01(e.fields(chainID, true))
			if id, sid := strOf(e, "ward_entry_id"), strOf(e, "source_id"); strings.Contains(id, "|") || strings.Contains(sid, "|") {
				warnings = append(warnings, "entry seq "+jsString(seqOf(e), true)+" ("+id+`) is ward_version 0.1 and its ward_entry_id or source_id contains "|", exposing it to delimiter-injection collision under the legacy hash scheme (SPEC Appendix A)`)
			}
		default:
			return broken("CHAIN_HASH_MISMATCH", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
				Detail{Key: "message", Value: jstr("unrecognized ward_version: " + version)}, e.detail("ward_version", "ward_version"))
		}
		if computed != strOf(e, "chain_hash") {
			return broken("CHAIN_HASH_MISMATCH", e.detail("seq", "seq"), e.detail("ward_entry_id", "ward_entry_id"),
				Detail{Key: "expected_chain_hash", Value: jstr(computed)}, e.detail("found_chain_hash", "chain_hash"))
		}
		k := src{strOf(e, "source_kind"), strOf(e, "source_id")}
		if seen[k] {
			return broken("DUPLICATE_SOURCE", e.detail("seq", "seq"), e.detail("source_kind", "source_kind"), e.detail("source_id", "source_id"))
		}
		seen[k] = true
		prev = strOf(e, "chain_hash")
	}
	last := es[len(es)-1]

	// Step 5: tips.
	var expectedKeyID *string
	if opts.ExpectedKeyID != nil {
		expectedKeyID = opts.ExpectedKeyID
	} else if opts.PublicKey != nil {
		id := keyset.KeyIDFromRaw(opts.PublicKey)
		expectedKeyID = &id
	}
	tipsVerified, sigsVerified := 0, 0
	tipsOutside := []jcs.Value{} // a window lists the tips it cannot check, never fails them
	for _, tv := range opts.Tips {
		to, _ := jcs.AsObject(tv)
		tip := entry{to}
		tipSeq, tipSeqPresent := tip.get("tip_seq")
		var at *entry
		for i := range es {
			if jsEqual(seqOf(es[i]), tipSeq, true, tipSeqPresent) {
				at = &es[i]
				break
			}
		}
		if at == nil && windowed {
			if !tipSeqPresent {
				tipSeq = nil
			}
			tipsOutside = append(tipsOutside, tipSeq)
			continue
		}
		if at == nil {
			return Result{Status: Partial, ChainID: chainID, Reason: "INCOMPLETE_CHAIN", Details: []Detail{
				{Key: "verified_through_seq", Value: float64(len(es))}, tip.detail("tip_references_seq", "tip_seq")}}
		}
		tipHash, tipHashPresent := tip.get("tip_chain_hash")
		if !jsEqual(tipHash, jstr(strOf(*at, "chain_hash")), tipHashPresent, true) {
			return broken("TIP_MISMATCH", tip.detail("tip_id", "tip_id"), tip.detail("tip_seq", "tip_seq"),
				Detail{Key: "expected", Value: jstr(strOf(*at, "chain_hash"))}, tip.detail("found", "tip_chain_hash"))
		}
		tipsVerified++
		keyID, keyIDPresent := tip.get("key_id")
		if keyIDPresent && expectedKeyID != nil && !jsEqual(keyID, jstr(*expectedKeyID), true, true) {
			return broken("KEY_ID_MISMATCH", tip.detail("tip_id", "tip_id"), tip.detail("tip_seq", "tip_seq"),
				Detail{Key: "expected_key_id", Value: jstr(*expectedKeyID)}, tip.detail("found_key_id", "key_id"))
		}
		sig, sigPresent := tip.get("sig")
		signed := jsTruthy(sig, sigPresent)
		if opts.RequireSignatures && !signed {
			return broken("SIGNATURE_REQUIRED", tip.detail("tip_id", "tip_id"), tip.detail("tip_seq", "tip_seq"))
		}
		tipID, tipIDPresent := tip.get("tip_id")
		switch {
		case signed && opts.PublicKey != nil:
			sigText, isStr := sig.(jcs.String)
			raw := nodeBase64(jsUTF8(sigText))
			if !isStr || len(opts.PublicKey) != ed25519.PublicKeySize || len(raw) != ed25519.SignatureSize ||
				!ed25519.Verify(opts.PublicKey, []byte(strOf(*at, "chain_hash")), raw) {
				return broken("TIP_SIGNATURE_INVALID", tip.detail("tip_id", "tip_id"), tip.detail("tip_seq", "tip_seq"), tip.detail("key_id", "key_id"))
			}
			sigsVerified++
		case signed && opts.Keyset != nil:
			res := keysetTip(tip, sig, strOf(*at, "chain_hash"), opts.Keyset)
			if res.Result != verify.Valid {
				return broken("TIP_SIGNATURE_INVALID", tip.detail("tip_id", "tip_id"), tip.detail("tip_seq", "tip_seq"), tip.detail("key_id", "key_id"),
					Detail{Key: "key_result", Value: jstr(res.Result)})
			}
			for _, w := range append(append([]string{}, res.Notes...), res.Warnings...) {
				warnings = append(warnings, "tip "+jsString(tipID, tipIDPresent)+" key "+res.KeyID+": "+w)
			}
			sigsVerified++
		case signed:
			warnings = append(warnings, "tip "+jsString(tipID, tipIDPresent)+" has a signature but no public key was provided for verification")
		case keyIDPresent:
			warnings = append(warnings, "tip "+jsString(tipID, tipIDPresent)+" declares key_id "+jsString(keyID, true)+" but carries no signature (possible downgrade)")
		}
	}
	if opts.RequireSignatures && sigsVerified == 0 {
		return broken("SIGNATURE_REQUIRED", Detail{Key: "message", Value: jstr("requireSignatures is set but no signature was verified")})
	}
	wv, _ := last.get("ward_version")
	seq, _ := last.get("seq")
	ch, _ := last.get("chain_hash")
	if windowed {
		ws := make([]jcs.Value, 0, len(warnings))
		for _, w := range warnings {
			ws = append(ws, jstr(w))
		}
		from, to := jsString(firstSeq, true), jsString(seq, true)
		return Result{Status: Partial, ChainID: chainID, Reason: "WINDOWED", Details: []Detail{
			{Key: "message", Value: jstr("window seq " + from + ".." + to + ": every link, seq and chain hash inside it verified; its first entry is not anchored to genesis (its prev_chain_hash is not checked against any earlier entry)")},
			{Key: "window_from", Value: firstSeq}, {Key: "window_to", Value: seq},
			{Key: "unanchored_seq", Value: firstSeq}, first.detail("unanchored_prev_chain_hash", "prev_chain_hash"),
			{Key: "ward_version", Value: wv}, {Key: "entry_count", Value: float64(len(es))},
			{Key: "head_seq", Value: seq}, {Key: "head_chain_hash", Value: ch}, {Key: "genesis_verified", Value: false},
			{Key: "tips_verified", Value: float64(tipsVerified)}, {Key: "signatures_verified", Value: float64(sigsVerified)},
			{Key: "tips_outside_window", Value: tipsOutside}, {Key: "warnings", Value: ws}}}
	}
	return Result{Status: Intact, ChainID: chainID, WardVersion: wv, EntryCount: len(es), HeadSeq: seq, HeadChainHash: ch,
		TipsVerified: tipsVerified, SignaturesVerified: sigsVerified, Warnings: warnings}
}

// keysetTip decides one signed tip through the key set: the P1 rule engine
// with purpose "ward-tip", signed bytes = the tip_chain_hash text, claimed
// time = created_at. A sig that is not standard base64 (as WARD tips carry)
// cannot verify.
func keysetTip(tip entry, sig jcs.Value, tipHash string, kt *KeysetTrust) verify.Result {
	kid, _ := tip.str("key_id")
	created, _ := tip.str("created_at")
	sigB64u := "!"
	if s, ok := sig.(jcs.String); ok {
		if raw, err := base64.StdEncoding.Strict().DecodeString(jsUTF8(s)); err == nil {
			sigB64u = base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	return verify.VerifyArtifact(verify.Artifact{
		Alg: "Ed25519", KeyID: jsUTF8(kid), Purpose: TipPurpose, Sig: sigB64u,
		SignedBytes: []byte(tipHash), ClaimedTime: jsUTF8(created),
	}, kt.Context)
}
