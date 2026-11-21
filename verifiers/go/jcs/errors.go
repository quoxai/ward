package jcs

// Error codes shared with the vectors (vectors/trust/canon/jcs) and the TS and
// Python references.
const (
	DuplicateKey     = "DUPLICATE_KEY"
	NonFinite        = "NON_FINITE"
	LoneSurrogate    = "LONE_SURROGATE"
	UnsupportedValue = "UNSUPPORTED_VALUE"
	ParseError       = "PARSE_ERROR"
	DepthExceeded    = "DEPTH_EXCEEDED"
)

// MaxDepth is the maximum JSON nesting depth for parse and canonicalise
// (draft Addendum 2 rule 3). Depth counts enclosing arrays and objects, the
// container itself included: a scalar is 0, [] is 1, [[]] is 2. Deeper is
// DEPTH_EXCEEDED.
const MaxDepth = 128

// Error is returned for any input the profile refuses; Code is the shared code.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(code, msg string) error { return &Error{Code: code, Msg: msg} }
