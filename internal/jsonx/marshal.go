// Package jsonx marshals JSON the way both this library's digests and
// its signed payloads need it: without encoding/json's HTML escaping.
package jsonx

import (
	"bytes"
	"encoding/json"
)

// Marshal is json.Marshal without HTML escaping.
//
// encoding/json escapes <, > and & as <, > and & by
// default, so that its output can be dropped into a <script> block
// unexamined. Nothing here is going into HTML, and the escaping is
// actively harmful in two places:
//
// A claim digest is meant to be recomputable by a consumer in another
// language. Go's default made "Smith & Co" hash differently from the
// same string canonicalised anywhere else, so a revocation backend
// written against a non-Go implementation would silently fail to match
// exactly the values that real names and addresses contain. RFC 8785
// (JCS) escapes only ", \ and the control characters, as ECMAScript's
// JSON.stringify does; this follows it.
//
// A record payload is the chain's input. Two implementations building
// the same logical record have to produce the same bytes, or their
// chains diverge while both verify against their own.
//
// Encoder.Encode appends a newline, which is not part of the value.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
