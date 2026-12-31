package config

import (
	"reflect"
	"testing"
)

func TestParseYAMLScalarsAndComments(t *testing.T) {
	doc := `
# leading comment
int: 443          # trailing comment
neg: -7
float: 1.5
yes: true
nope: false
nothing: null
tilde: ~
empty:
plain: hello world
url: https://example.com:8080/path
quoted: 'it''s #1'
dq: "a\tb\n\"q\" # not comment"
`
	v, err := ParseYAML([]byte(doc))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("want map, got %T", v)
	}
	want := map[string]any{
		"int":     443,
		"neg":     -7,
		"float":   1.5,
		"yes":     true,
		"nope":    false,
		"nothing": nil,
		"tilde":   nil,
		"empty":   nil,
		"plain":   "hello world",
		"url":     "https://example.com:8080/path",
		"quoted":  "it's #1",
		"dq":      "a\tb\n\"q\" # not comment",
	}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("map mismatch:\n got %#v\nwant %#v", m, want)
	}
}

func TestParseYAMLNestedBlocks(t *testing.T) {
	doc := `
outer:
  name: test
  inner:
    a: 1
    b: two
list:
  - one
  - two
  - three
proxies:
  - name: p1
    server: 1.2.3.4
    port: 443
    opts:
      mode: http
  - name: p2
    server: 5.6.7.8
    port: 8443
dashonly:
  - alpha: 1
    beta: 2
  - alpha: 3
    beta: 4
`
	v, err := ParseYAML([]byte(doc))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	m := v.(map[string]any)
	if !reflect.DeepEqual(m["list"], []any{"one", "two", "three"}) {
		t.Fatalf("list = %#v", m["list"])
	}
	p1 := m["proxies"].([]any)[0].(map[string]any)
	if p1["name"] != "p1" || p1["port"] != 443 {
		t.Fatalf("proxies[0] = %#v", p1)
	}
	if p1["opts"].(map[string]any)["mode"] != "http" {
		t.Fatalf("nested opts = %#v", p1["opts"])
	}
	d0 := m["dashonly"].([]any)[0].(map[string]any)
	if d0["beta"] != 2 { // plain scalar typed as int
		t.Fatalf("dash item map = %#v", d0)
	}
}

func TestParseYAMLFlowCollections(t *testing.T) {
	doc := `
inline: {a: 1, b: [x, y, z], c: {d: true}, e: 'q, r'}
arr: [1, 2, three, "four, five"]
emptymap: {}
emptyarr: []
`
	v, err := ParseYAML([]byte(doc))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	m := v.(map[string]any)
	in := m["inline"].(map[string]any)
	if in["a"] != 1 || !reflect.DeepEqual(in["b"], []any{"x", "y", "z"}) {
		t.Fatalf("inline = %#v", in)
	}
	if in["c"].(map[string]any)["d"] != true {
		t.Fatalf("inline.c = %#v", in["c"])
	}
	if in["e"] != "q, r" {
		t.Fatalf("inline.e = %#v", in["e"])
	}
	if !reflect.DeepEqual(m["arr"], []any{1, 2, "three", "four, five"}) {
		t.Fatalf("arr = %#v", m["arr"])
	}
	if len(m["emptymap"].(map[string]any)) != 0 || len(m["emptyarr"].([]any)) != 0 {
		t.Fatalf("empty collections = %#v", m)
	}
}

func TestParseYAMLQuotedKeysAndSeqOfMaps(t *testing.T) {
	doc := `
proxies:
  - "name": 'weird # key'
    server: h
headers:
  "Host": cdn.example.com
`
	v, err := ParseYAML([]byte(doc))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	m := v.(map[string]any)
	p := m["proxies"].([]any)[0].(map[string]any)
	if p["name"] != "weird # key" {
		t.Fatalf("quoted key value = %#v", p)
	}
	if m["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("headers = %#v", m["headers"])
	}
}

func TestParseYAMLErrors(t *testing.T) {
	if _, err := ParseYAML([]byte("a:\n\tb: 1")); err == nil {
		t.Fatal("want error for tab indentation")
	}
	if _, err := ParseYAML([]byte("a: |\n  block")); err == nil {
		t.Fatal("want error for block scalar")
	}
}

func TestParseYAMLEmptyDocument(t *testing.T) {
	v, err := ParseYAML([]byte("# only a comment\n\n"))
	if err != nil || v != nil {
		t.Fatalf("empty doc: %v %#v", err, v)
	}
}
