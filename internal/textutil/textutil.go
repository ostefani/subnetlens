// Copyright (c) 2026 Olha Stefanishyna. MIT License.

package textutil

import (
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// SanitizeInline removes terminal control characters and collapses
// whitespace so untrusted network text is safe to render inline. ZWJ/ZWNJ are
// retained between non-space text for emoji and language shaping; malformed
// leading/trailing/repeated joiners and other format controls (including
// bidi overrides/isolates) are removed. It does not defend against confusables
// or invisible-but-printable characters; hostname policy belongs elsewhere.
func SanitizeInline(s string) string {
	if s == "" {
		return ""
	}

	s = ansi.Strip(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\u200c' || r == '\u200d':
			return r
		case unicode.IsPrint(r):
			return r
		case unicode.IsSpace(r):
			return ' '
		default:
			return -1
		}
	}, s)

	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if !strings.ContainsAny(s, "\u200c\u200d") {
		return s
	}
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(s))
	for i, r := range runes {
		// Check original neighbors so removing a malformed run cannot make
		// its final joiner appear valid. Valid emoji/script chains survive.
		if isJoiner(r) && (i == 0 || i == len(runes)-1 ||
			unicode.IsSpace(runes[i-1]) || unicode.IsSpace(runes[i+1]) ||
			isJoiner(runes[i-1]) || isJoiner(runes[i+1])) {
			continue
		}
		out.WriteRune(r)
	}
	// Removing edge joiners can expose spaces that now need collapsing.
	return strings.Join(strings.Fields(out.String()), " ")
}

func isJoiner(r rune) bool {
	return r == '\u200c' || r == '\u200d'
}

// Truncate shortens s to at most width display cells, appending an ellipsis
// when content was cut, so table layouts never overflow their columns.
// Non-positive widths yield the empty string.
func Truncate(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return ansi.Truncate(s, width, "…")
}
