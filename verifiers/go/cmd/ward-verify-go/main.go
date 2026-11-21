// Command ward-verify-go verifies one artifact (a JSON envelope or a
// COSE_Sign1 file) against a key set and a pinned root, with the TRUST-LAYER
// P1 rules, and prints the shared result code on the first line.
//
//	ward-verify-go -keyset keyset.json -root root.json -purpose report [-time T] [-last-seen-seq N] [-tsa tsa.json] artifact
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
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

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
