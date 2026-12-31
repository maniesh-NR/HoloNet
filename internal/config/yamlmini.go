// Package config — yamlmini.go implements a minimal YAML subset parser
// sufficient for Clash/mihomo proxy lists and similar configuration
// documents. It produces trees of map[string]any / []any / string / int /
// float64 / bool / nil.
//
// Supported syntax:
//
//   - block mappings and block sequences via space indentation
//   - inline flow mappings {a: b, c: [1, 2]} and flow sequences [a, b]
//   - single-quoted ('...' with ” escape) and double-quoted ("..." with
//     \n \t \" \\ \/ \uXXXX escapes) scalars
//   - plain scalars: null/~, true/false, integers, floats, everything else
//     is a string
//   - comments starting with '#' (outside quotes, preceded by whitespace
//     or line start)
//
// NOT supported (returns an error or misparses — documented limitation):
//
//   - anchors &x / aliases *x and merge keys <<:
//   - tags (!!str, !!binary, ...)
//   - block scalars | and > and chomping indicators (|- |+ >- ...)
//   - multi-line flow collections (a { or [ must close on the same line)
//   - tabs for indentation
//   - multiple documents (--- / ...)
//   - complex mapping keys (keys are strings only)
package config

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

type yamlLine struct {
	indent int    // number of leading spaces
	text   string // content with comments stripped, no leading spaces
	num    int    // 1-based source line number for error messages
}

// ParseYAML parses data as a YAML subset document and returns a tree of
// map[string]any, []any and scalars. An empty document yields nil.
func ParseYAML(data []byte) (any, error) {
	lines, err := yamlScanLines(string(data))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, nil
	}
	v, next, err := yamlParseBlock(lines, 0, 0)
	if err != nil {
		return nil, err
	}
	if next < len(lines) {
		return nil, fmt.Errorf("yaml: line %d: unexpected content %q", lines[next].num, lines[next].text)
	}
	return v, nil
}

// yamlScanLines splits the document into significant lines, stripping
// comments and blank lines and validating indentation.
func yamlScanLines(s string) ([]yamlLine, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	raw := strings.Split(s, "\n")
	out := make([]yamlLine, 0, len(raw))
	for i, r := range raw {
		indent := 0
		for indent < len(r) && r[indent] == ' ' {
			indent++
		}
		if indent < len(r) && r[indent] == '\t' {
			return nil, fmt.Errorf("yaml: line %d: tab indentation is not supported", i+1)
		}
		body, err := yamlStripComment(r[indent:])
		if err != nil {
			return nil, fmt.Errorf("yaml: line %d: %v", i+1, err)
		}
		if body == "" {
			continue
		}
		out = append(out, yamlLine{indent: indent, text: body, num: i + 1})
	}
	return out, nil
}

// yamlStripComment removes a trailing '#' comment (only when outside
// quotes and preceded by whitespace or at position 0).
func yamlStripComment(s string) (string, error) {
	var quote byte // 0 none, '\'' or '"'
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == 0 && c == '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " \t"), nil
			}
		case quote == 0 && (c == '\'' || c == '"'):
			var err error
			i, err = yamlSkipQuoted(s, i)
			if err != nil {
				return "", err
			}
			quote = 0
		}
	}
	return strings.TrimRight(s, " \t"), nil
}

// yamlSkipQuoted returns the index just past the quoted scalar starting at
// s[i] (s[i] is the opening quote).
func yamlSkipQuoted(s string, i int) (int, error) {
	q := s[i]
	for j := i + 1; j < len(s); j++ {
		if q == '"' && s[j] == '\\' {
			j++ // skip escaped char
			continue
		}
		if s[j] == q {
			if q == '\'' && j+1 < len(s) && s[j+1] == '\'' {
				j++ // '' is an escaped single quote
				continue
			}
			return j + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated %c quote", q)
}

func yamlIsSeqEntry(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

// yamlParseBlock parses one node (mapping, sequence or scalar) whose first
// line is lines[i] with indentation >= minIndent.
func yamlParseBlock(ls []yamlLine, i, minIndent int) (any, int, error) {
	if i >= len(ls) || ls[i].indent < minIndent {
		return nil, i, nil
	}
	ind := ls[i].indent
	switch {
	case yamlIsSeqEntry(ls[i].text):
		return yamlParseSeq(ls, i, ind)
	default: // mapping key or plain scalar
		if _, _, ok := yamlSplitKey(ls[i].text); ok {
			return yamlParseMap(ls, i, ind)
		}
		v, err := yamlScalar(ls[i].text)
		if err != nil {
			return nil, i, fmt.Errorf("yaml: line %d: %v", ls[i].num, err)
		}
		return v, i + 1, nil
	}
}

func yamlParseMap(ls []yamlLine, i, ind int) (any, int, error) {
	m := map[string]any{}
	for i < len(ls) && ls[i].indent == ind && !yamlIsSeqEntry(ls[i].text) {
		key, rest, ok := yamlSplitKey(ls[i].text)
		if !ok {
			return nil, i, fmt.Errorf("yaml: line %d: expected \"key: value\"", ls[i].num)
		}
		i++
		switch {
		case rest == "":
			// Nested block (or explicit null when nothing deeper follows).
			if i < len(ls) && ls[i].indent > ind {
				v, ni, err := yamlParseBlock(ls, i, ind+1)
				if err != nil {
					return nil, i, err
				}
				m[key] = v
				i = ni
			} else {
				m[key] = nil
			}
		case rest[0] == '|' || rest[0] == '>':
			return nil, i, fmt.Errorf("yaml: line %d: block scalars (| >) are not supported", ls[i].num)
		default:
			v, err := yamlScalar(rest)
			if err != nil {
				return nil, i, fmt.Errorf("yaml: line %d: %v", ls[i].num, err)
			}
			m[key] = v
		}
	}
	return m, i, nil
}

func yamlParseSeq(ls []yamlLine, i, ind int) (any, int, error) {
	out := []any{}
	for i < len(ls) && ls[i].indent == ind && yamlIsSeqEntry(ls[i].text) {
		after := strings.TrimLeft(ls[i].text[1:], " ")
		if after == "" {
			// "-" on its own: the item is the block below.
			i++
			if i < len(ls) && ls[i].indent > ind {
				v, ni, err := yamlParseBlock(ls, i, ind+1)
				if err != nil {
					return nil, i, err
				}
				out = append(out, v)
				i = ni
			} else {
				out = append(out, nil)
			}
			continue
		}
		// Rewrite "- content" as a synthetic line at the content column so
		// that "- key: v" plus following lines parse as one mapping item.
		col := ind + 1 + (len(ls[i].text) - 1 - len(after))
		ls[i] = yamlLine{indent: col, text: after, num: ls[i].num}
		v, ni, err := yamlParseBlock(ls, i, ind+1)
		if err != nil {
			return nil, i, err
		}
		out = append(out, v)
		i = ni
	}
	return out, i, nil
}

// yamlSplitKey splits "key: rest" at the first ':' that is outside quotes
// and followed by a space or end-of-line. Quoted keys are supported.
func yamlSplitKey(text string) (key, rest string, ok bool) {
	if text == "" {
		return "", "", false
	}
	if c := text[0]; c == '\'' || c == '"' {
		end, err := yamlSkipQuoted(text, 0)
		if err != nil {
			return "", "", false
		}
		v, err := yamlScalar(text[:end])
		if err != nil {
			return "", "", false
		}
		k, isStr := v.(string)
		if !isStr {
			return "", "", false
		}
		tail := strings.TrimLeft(text[end:], " ")
		if strings.HasPrefix(tail, ":") && (len(tail) == 1 || tail[1] == ' ') {
			return k, strings.TrimSpace(tail[1:]), true
		}
		return "", "", false
	}
	for i := 0; i < len(text); i++ {
		if text[i] == ':' && (i+1 == len(text) || text[i+1] == ' ') {
			return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true
		}
	}
	return "", "", false
}

// yamlScalar converts one scalar token (possibly a quoted string or a flow
// collection) to a Go value.
func yamlScalar(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	switch s[0] {
	case '\'':
		return yamlUnquoteSingle(s)
	case '"':
		return yamlUnquoteDouble(s)
	case '{':
		return yamlFlowMap(s)
	case '[':
		return yamlFlowSeq(s)
	}
	return yamlPlain(s), nil
}

// yamlPlain applies YAML core-schema typing to a plain scalar.
func yamlPlain(s string) any {
	switch strings.ToLower(s) {
	case "null", "~":
		return nil
	case "true":
		return true
	case "false":
		return false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return int(n)
	}
	if strings.HasPrefix(s, "0o") {
		if n, err := strconv.ParseInt(s[2:], 8, 64); err == nil {
			return int(n)
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}

func yamlUnquoteSingle(s string) (string, error) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", fmt.Errorf("bad single-quoted scalar %q", s)
	}
	return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
}

func yamlUnquoteDouble(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("bad double-quoted scalar %q", s)
	}
	body := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", fmt.Errorf("dangling escape in %q", s)
		}
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case '"', '\\', '/', '\'', ' ':
			b.WriteByte(body[i])
		case 'x', 'u', 'U':
			width := map[byte]int{'x': 2, 'u': 4, 'U': 8}[body[i]]
			if i+width >= len(body) {
				return "", fmt.Errorf("bad \\%c escape in %q", body[i], s)
			}
			n, err := strconv.ParseUint(body[i+1:i+1+width], 16, 32)
			if err != nil {
				return "", fmt.Errorf("bad \\%c escape in %q", body[i], s)
			}
			i += width
			r := rune(n)
			if utf16.IsSurrogate(r) {
				r = 0xFFFD
			}
			b.WriteRune(r)
		default:
			return "", fmt.Errorf("unsupported escape \\%c in %q", body[i], s)
		}
	}
	return b.String(), nil
}

// yamlFlowMap parses "{a: b, c: [1, 2]}" (single line only).
func yamlFlowMap(s string) (any, error) {
	if !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("unterminated flow mapping %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	m := map[string]any{}
	if inner == "" {
		return m, nil
	}
	parts, err := yamlFlowSplit(inner)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		key, rest, ok := yamlSplitKey(strings.TrimSpace(p))
		if !ok {
			return nil, fmt.Errorf("expected \"key: value\" in flow mapping %q", s)
		}
		v, err := yamlScalar(rest)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	return m, nil
}

// yamlFlowSeq parses "[a, {b: c}, 3]" (single line only).
func yamlFlowSeq(s string) (any, error) {
	if !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("unterminated flow sequence %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := []any{}
	if inner == "" {
		return out, nil
	}
	parts, err := yamlFlowSplit(inner)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		v, err := yamlScalar(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// yamlFlowSplit splits flow-collection content on top-level commas,
// respecting {} [] nesting and quotes.
func yamlFlowSplit(s string) ([]string, error) {
	var (
		out   []string
		depth int
		start int
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'', '"':
			end, err := yamlSkipQuoted(s, i)
			if err != nil {
				return nil, err
			}
			i = end - 1
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unbalanced brackets in %q", s)
			}
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced brackets in %q", s)
	}
	out = append(out, s[start:])
	return out, nil
}
