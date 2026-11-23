// Command ward-verify-go verifies one artifact (a JSON envelope or a
// COSE_Sign1 file) against a key set and a pinned root, with the TRUST-LAYER
// P1 rules, and prints the shared result code on the first line.
//
//	ward-verify-go -keyset keyset.json -root root.json -purpose report [-time T] [-last-seen-seq N] [-tsa tsa.json] artifact
//
// With the `chain` subcommand it verifies a whole WARD chain export
// ({chain_id, entries, tips?}, as ward-sdk writes it) and prints the
// ward_verification_result status on the first line:
//
//	ward-verify-go chain [-pubkey tip-key.pem [-key-id ID]] [-require-signatures] export.json
//	ward-verify-go chain -keyset keyset.json -root root.json [-last-seen-seq N] [-tsa tsa.json] [-require-signatures] export.json
//
// Tip signatures are checked against a PEM (SPKI Ed25519) public key, or
// through a key set (the tip key_id must resolve to a key with purpose
// "ward-tip"). Chain exit status (VERIFICATION.md section 6): 0 INTACT,
// 1 BROKEN, 3 PARTIAL, 2 for a usage or input error and for UNVERIFIABLE
// (an NFC decision this standard-library-only verifier cannot make).
//
// The artifact is a JSON envelope ({message, signature: {canon, alg, key_id,
// sig}}) when its first non-blank byte is "{", otherwise a binary COSE_Sign1.
// -root and -tsa take a pinned key {key_id, alg, public_key} or an array of
// them. -time is the artifact's claimed time (RFC 3339 UTC); it defaults to
// the message's top-level "issued_at".
//
// Exit status: 0 for VALID, 1 for any other result code, 2 for a usage or
// input error.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/quoxai/ward/verifiers/go/chain"
	"github.com/quoxai/ward/verifiers/go/cose"
	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/keyset"
	"github.com/quoxai/ward/verifiers/go/verify"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func readJSON(path string) (jcs.Value, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v, err := jcs.ParseUTF8(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func readPinned(path string) ([]keyset.PinnedKey, error) {
	v, err := readJSON(path)
	if err != nil {
		return nil, err
	}
	if _, isObj := jcs.AsObject(v); isObj {
		v = []jcs.Value{v}
	}
	keys := keyset.PinnedKeysFromValue(v)
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no pinned key ({key_id, alg, public_key})", path)
	}
	for _, k := range keys {
		if k.KeyID == "" || k.Alg == "" || k.PublicKey == "" {
			return nil, fmt.Errorf("%s: a pinned key needs string key_id, alg and public_key", path)
		}
	}
	return keys, nil
}

func issuedAt(msg jcs.Value) string {
	o, ok := jcs.AsObject(msg)
	if !ok {
		return ""
	}
	v, _ := o.Get("issued_at")
	s, _ := jcs.AsString(v)
	return s
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "chain" {
		return runChain(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("ward-verify-go", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ksPath := fs.String("keyset", "", "key set document (JSON)")
	rootPath := fs.String("root", "", "pinned root key, or an array of them (JSON)")
	purpose := fs.String("purpose", "", "purpose the signing key must hold (e.g. report, ward-tip)")
	claimed := fs.String("time", "", "claimed time, RFC 3339 UTC (default: the message's issued_at)")
	lastSeen := fs.String("last-seen-seq", "", "highest key set seq accepted before (rollback guard)")
	tsaPath := fs.String("tsa", "", "trusted time authority key(s) (JSON)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ward-verify-go -keyset FILE -root FILE -purpose P [-time T] [-last-seen-seq N] [-tsa FILE] ARTIFACT")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || *ksPath == "" || *rootPath == "" || *purpose == "" {
		fs.Usage()
		return 2
	}
	usage := func(err error) int {
		fmt.Fprintln(stderr, "ward-verify-go:", err)
		return 2
	}

	ks, err := readJSON(*ksPath)
	if err != nil {
		return usage(err)
	}
	roots, err := readPinned(*rootPath)
	if err != nil {
		return usage(err)
	}
	opts := verify.EnvelopeOptions{
		Context: verify.Context{Keyset: ks, PinnedRoots: roots, TrustedTimeAuthorities: []keyset.PinnedKey{}},
		Purpose: *purpose,
	}
	if *tsaPath != "" {
		if opts.TrustedTimeAuthorities, err = readPinned(*tsaPath); err != nil {
			return usage(err)
		}
	}
	if *lastSeen != "" {
		n, err := strconv.ParseFloat(*lastSeen, 64)
		if err != nil {
			return usage(fmt.Errorf("-last-seen-seq: %w", err))
		}
		opts.LastSeenSeq = &n
	}

	art, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return usage(err)
	}
	var res verify.Result
	if t := bytes.TrimLeft(art, " \t\r\n"); len(t) > 0 && t[0] == '{' {
		env, err := jcs.ParseUTF8(art)
		if err != nil {
			return usage(fmt.Errorf("%s: %w", fs.Arg(0), err))
		}
		opts.ClaimedTime = *claimed
		if opts.ClaimedTime == "" {
			if o, ok := jcs.AsObject(env); ok {
				m, _ := o.Get("message")
				opts.ClaimedTime = issuedAt(m)
			}
		}
		res = verify.VerifyJSONEnvelope(env, opts)
	} else {
		opts.ClaimedTime = *claimed
		if opts.ClaimedTime == "" {
			if p, ok := cose.Payload(art); ok {
				if m, err := jcs.ParseUTF8(p); err == nil {
					opts.ClaimedTime = issuedAt(m)
				}
			}
		}
		res = cose.VerifySign1(art, opts)
	}

	fmt.Fprintln(stdout, res.Result)
	if len(res.Notes) > 0 {
		fmt.Fprintln(stdout, "notes:", strings.Join(res.Notes, ","))
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintln(stdout, "warnings:", strings.Join(res.Warnings, ","))
	}
	if res.KeyID != "" {
		fmt.Fprintln(stdout, "key_id:", res.KeyID)
	}
	if res.Detail != "" {
		fmt.Fprintln(stdout, "detail:", res.Detail)
	}
	if res.Result == verify.Valid {
		return 0
	}
	return 1
}

func readPEMKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 public key", path)
	}
	return pub, nil
}

func runChain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ward-verify-go chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubPath := fs.String("pubkey", "", "tip signing public key, PEM (SPKI Ed25519)")
	keyID := fs.String("key-id", "", "key_id the tips must carry (default with -pubkey: hex of the key's first 8 bytes)")
	ksPath := fs.String("keyset", "", "key set document (JSON) to resolve tip keys through")
	rootPath := fs.String("root", "", "pinned root key, or an array of them (JSON); required with -keyset")
	lastSeen := fs.String("last-seen-seq", "", "highest key set seq accepted before (rollback guard)")
	tsaPath := fs.String("tsa", "", "trusted time authority key(s) (JSON)")
	requireSigs := fs.Bool("require-signatures", false, "an unsigned tip, or no verified signature, is BROKEN (SIGNATURE_REQUIRED)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ward-verify-go chain [-pubkey PEM [-key-id ID] | -keyset FILE -root FILE [-last-seen-seq N] [-tsa FILE]] [-require-signatures] EXPORT")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func(err error) int {
		fmt.Fprintln(stderr, "ward-verify-go chain:", err)
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if *pubPath != "" && *ksPath != "" {
		return usage(fmt.Errorf("-pubkey and -keyset are exclusive"))
	}
	if (*ksPath == "") != (*rootPath == "") {
		return usage(fmt.Errorf("-keyset and -root go together"))
	}
	if *keyID != "" && *pubPath == "" {
		return usage(fmt.Errorf("-key-id needs -pubkey"))
	}
	opts := chain.Options{RequireSignatures: *requireSigs}
	if *pubPath != "" {
		pub, err := readPEMKey(*pubPath)
		if err != nil {
			return usage(err)
		}
		opts.PublicKey = pub
		if *keyID != "" {
			opts.ExpectedKeyID = keyID
		}
	}
	if *ksPath != "" {
		ks, err := readJSON(*ksPath)
		if err != nil {
			return usage(err)
		}
		roots, err := readPinned(*rootPath)
		if err != nil {
			return usage(err)
		}
		ctx := verify.Context{Keyset: ks, PinnedRoots: roots, TrustedTimeAuthorities: []keyset.PinnedKey{}}
		if *tsaPath != "" {
			if ctx.TrustedTimeAuthorities, err = readPinned(*tsaPath); err != nil {
				return usage(err)
			}
		}
		if *lastSeen != "" {
			n, err := strconv.ParseFloat(*lastSeen, 64)
			if err != nil {
				return usage(fmt.Errorf("-last-seen-seq: %w", err))
			}
			ctx.LastSeenSeq = &n
		}
		opts.Keyset = &chain.KeysetTrust{Context: ctx}
	}

	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return usage(err)
	}
	doc, err := jcs.ParseUTF8(b)
	if err != nil {
		// A duplicate member name is a Step 0 failure (VERIFICATION.md section 3, Step 0.1).
		if je, ok := err.(*jcs.Error); ok && je.Code == jcs.DuplicateKey {
			fmt.Fprintln(stdout, chain.Broken)
			fmt.Fprintln(stdout, "reason: SCHEMA_INVALID")
			fmt.Fprintln(stdout, "detail: duplicate JSON member name (SPEC 3.2 rule 5)")
			return 1
		}
		return usage(fmt.Errorf("%s: %w", fs.Arg(0), err))
	}
	o, ok := jcs.AsObject(doc)
	if !ok {
		return usage(fmt.Errorf("%s: not a chain export object", fs.Arg(0)))
	}
	cidV, _ := o.Get("chain_id")
	cid, ok := jcs.AsString(cidV)
	if !ok {
		return usage(fmt.Errorf("%s: chain_id must be a string", fs.Arg(0)))
	}
	entV, _ := o.Get("entries")
	entries, ok := jcs.AsArray(entV)
	if !ok {
		return usage(fmt.Errorf("%s: entries must be an array", fs.Arg(0)))
	}
	if tv, present := o.Get("tips"); present && tv != nil {
		if opts.Tips, ok = jcs.AsArray(tv); !ok {
			return usage(fmt.Errorf("%s: tips must be an array", fs.Arg(0)))
		}
	}

	r := chain.Verify(cid, entries, opts)
	fmt.Fprintln(stdout, r.Status)
	fmt.Fprintln(stdout, "chain_id:", cid)
	if r.Status == chain.Intact {
		hs, _ := jcs.Canonicalize(r.HeadSeq)
		hh, _ := jcs.AsString(r.HeadChainHash)
		fmt.Fprintln(stdout, "head_seq:", string(hs))
		fmt.Fprintln(stdout, "head_chain_hash:", hh)
		fmt.Fprintln(stdout, "tips_verified:", r.TipsVerified)
		fmt.Fprintln(stdout, "signatures_verified:", r.SignaturesVerified)
		for _, w := range r.Warnings {
			fmt.Fprintln(stdout, "warning:", w)
		}
		return 0
	}
	fmt.Fprintln(stdout, "reason:", r.Reason)
	for _, d := range r.Details {
		if d.Absent {
			continue
		}
		v, err := jcs.Canonicalize(d.Value)
		if s, isStr := jcs.AsString(d.Value); isStr {
			fmt.Fprintf(stdout, "%s: %s\n", d.Key, s)
		} else if err == nil {
			fmt.Fprintf(stdout, "%s: %s\n", d.Key, v)
		}
	}
	switch r.Status {
	case chain.Broken:
		return 1
	case chain.Partial:
		return 3
	}
	return 2
}
