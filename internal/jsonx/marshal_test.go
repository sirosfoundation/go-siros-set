package jsonx

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestMarshalLeavesHTMLAlone is the whole point of the package:
// encoding/json escapes <, > and & so its output is safe inside a
// <script> block, which makes the same value hash differently here than
// in any implementation that follows RFC 8785.
func TestMarshalLeavesHTMLAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want string
	}{
		"ampersand":  {"Smith & Co", `"Smith & Co"`},
		"angles":     {"a<b>c", `"a<b>c"`},
		"all three":  {"<&>", `"<&>"`},
		"in a map":   {map[string]string{"k&": "v<"}, `{"k&":"v<"}`},
		"in a slice": {[]string{"&"}, `["&"]`},
		"plain":      {"plain", `"plain"`},
		"quote":      {`a"b`, `"a\"b"`},
		"backslash":  {`a\b`, `"a\\b"`},
		"newline":    {"a\nb", `"a\nb"`},
		"unicode":    {"Löwe", `"Löwe"`},
		"number":     {42, `42`},
		"null":       {nil, `null`},
		"nested":     {map[string]any{"a": []any{"&"}}, `{"a":["&"]}`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Marshal(tc.in)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("Marshal(%v) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}

// TestMarshalDropsEncodersNewline: Encoder.Encode appends one, and it is
// not part of the value. A stray newline would land in a signed payload
// and in every digest.
func TestMarshalDropsEncodersNewline(t *testing.T) {
	got, err := Marshal("x")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(got), '\n') {
		t.Errorf("Marshal kept the encoder's newline: %q", got)
	}
	if string(got) != `"x"` {
		t.Errorf("Marshal = %q, want %q", got, `"x"`)
	}
}

// TestMarshalReportsWhatItCannotEncode: a value with no JSON form has to
// surface as an error, never as partial bytes that get signed anyway.
func TestMarshalReportsWhatItCannotEncode(t *testing.T) {
	for name, v := range map[string]any{
		"channel":         make(chan int),
		"func":            func() {},
		"map with a func": map[string]any{"f": func() {}},
	} {
		got, err := Marshal(v)
		if err == nil {
			t.Errorf("%s: must be refused, got %q", name, got)
		}
		if got != nil {
			t.Errorf("%s: must return no bytes on failure, got %q", name, got)
		}
	}
}

// TestMarshalMatchesStdlibWhereHTMLIsNotInvolved: the only intended
// difference is the escaping, so anything without <, > or & must come
// out byte-identical to json.Marshal.
func TestMarshalMatchesStdlibWhereHTMLIsNotInvolved(t *testing.T) {
	for _, v := range []any{
		"plain", 42, 3.5, true, nil,
		[]any{1, "two", false},
		map[string]any{"b": 2, "a": 1},
		map[string]any{"ünïcode": "Löwe", "tab": "a\tb"},
	} {
		mine, err := Marshal(v)
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		std, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		if string(mine) != string(std) {
			t.Errorf("Marshal(%v) = %s, json.Marshal = %s", v, mine, std)
		}
	}
}
