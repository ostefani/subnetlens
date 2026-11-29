// Copyright (c) 2026 Olha Stefanishyna. MIT License.

package textutil

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

func TestTruncate(t *testing.T) {
	tests := []struct {
		name  string
		s     string
		width int
		want  string
	}{
		{"short unchanged", "printer", 10, "printer"},
		{"exact unchanged", "printer", 7, "printer"},
		{"empty", "", 10, ""},
		{"zero width", "printer", 0, ""},
		{"long truncated", "hello world", 8, "hello w…"},
		{"unicode truncated", "héllo wörld", 8, "héllo w…"},
		{"combining marks tight width", "e\u0301e\u0301", 1, "…"},
		{"combining marks exact width", "e\u0301e\u0301", 2, "e\u0301e\u0301"},
		{"combining mark at cut", "e\u0301e\u0301x", 2, "e\u0301…"},
		{"ZWJ emoji odd width", "👩‍💻👩‍💻", 3, "👩‍💻…"},
		{"CJK odd width", "打印", 3, "打…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Truncate(tt.s, tt.width); got != tt.want {
				t.Fatalf("Truncate(%q, %d) = %q, want %q", tt.s, tt.width, got, tt.want)
			}
		})
	}
}

func TestSanitizeInline(t *testing.T) {
	if got := SanitizeInline("  hello\tworld\n"); got != "hello world" {
		t.Fatalf("expected whitespace collapsed, got %q", got)
	}
	if got := SanitizeInline("a\x00b\x01c"); got != "abc" {
		t.Fatalf("expected control characters stripped, got %q", got)
	}
	if got := SanitizeInline(""); got != "" {
		t.Fatalf("expected empty to stay empty, got %q", got)
	}
	if strings.Contains(SanitizeInline("\x1b[31mred\x1b[0m"), "\x1b") {
		t.Fatal("expected ANSI escapes stripped")
	}
}

func TestSanitizeInlineInvalidUTF8(t *testing.T) {
	got := SanitizeInline("before\xff\xfered")
	if !utf8.ValidString(got) {
		t.Fatalf("sanitizer returned invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "before") || !strings.Contains(got, "red") {
		t.Fatalf("sanitizer lost visible text: %q", got)
	}
}

func TestSanitizeInlineJoinerPolicy(t *testing.T) {
	for _, value := range []string{"👩‍💻", "می\u200cروم", "left\u200dright"} {
		if got := SanitizeInline(value); got != value {
			t.Errorf("joiners must survive: got %q, want %q", got, value)
		}
	}
	if got := SanitizeInline("left\u202eright\u2066end\u2069\u200e\u200b\ufeff"); got != "leftrightend" {
		t.Fatalf("unexpected bidi/format control output: %q", got)
	}
}

func FuzzSanitizeInline(f *testing.F) {
	for _, seed := range []string{
		"", "hello world", "before\xff\xfered", "a\r\nb\t",
		"before\x1b[2Jred\x1b]52;c;YmFk\a",
		"\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\",
		"\x9b31mred\x9b0m", "left\u202eright\u2066end\u2069", "👩‍💻", "می\u200cروم", "\u200d", "a\u200d\u200db", "a \u200d b", "\u200d a \u200c", "👨‍👩‍👧‍👦",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 4096 {
			t.Skip()
		}
		got := SanitizeInline(value)
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8 output for %q: %q", value, got)
		}
		for _, r := range got {
			if unicode.IsControl(r) || (unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d') {
				t.Fatalf("control/format rune U+%04X survived: %q", r, got)
			}
		}
		runes := []rune(got)
		for i, r := range runes {
			if r != '\u200c' && r != '\u200d' {
				continue
			}
			if i == 0 || i == len(runes)-1 || unicode.IsSpace(runes[i-1]) || unicode.IsSpace(runes[i+1]) ||
				unicode.Is(unicode.Cf, runes[i-1]) || unicode.Is(unicode.Cf, runes[i+1]) {
				t.Fatalf("joiner lacks valid text neighbors: %q", got)
			}
		}
		if again := SanitizeInline(got); again != got {
			t.Fatalf("sanitization is not idempotent: once=%q twice=%q", got, again)
		}
	})
}

func TestSanitizeInlineMalformedJoiners(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"only ZWJ", "\u200d", ""}, {"only ZWNJ", "\u200c", ""},
		{"leading", "\u200dname", "name"}, {"trailing", "name\u200c", "name"},
		{"doubled", "a\u200d\u200db", "ab"}, {"mixed run", "a\u200c\u200d\u200cb", "ab"},
		{"before space", "a\u200d b", "a b"}, {"after space", "a \u200cb", "a b"},
		{"between spaces", "a \u200d b", "a b"}, {"edge spaces", "\u200d a \u200c", "a"},
		{"family emoji", "👨‍👩‍👧‍👦", "👨‍👩‍👧‍👦"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeInline(tc.value); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTruncateWidthInvariant(t *testing.T) {
	for _, value := range []string{"0\uaa30", "0\uaa300", "e\u0301e\u0301", "👩‍💻👩‍💻", "打印"} {
		t.Run(value, func(t *testing.T) {
			for width := 1; width <= 16; width++ {
				got := Truncate(value, width)
				if cells := ansi.StringWidth(got); cells > width {
					t.Fatalf("Truncate(%+q,%d)=%+q occupies %d cells", value, width, got, cells)
				}
			}
		})
	}
}

func FuzzTruncate(f *testing.F) {
	for _, seed := range []struct {
		value string
		width uint8
	}{
		{"0\uaa30", 1}, {"0\uaa300", 2}, {"e\u0301e\u0301", 1}, {"👩‍💻👩‍💻", 3}, {"打印", 3}, {"hello world", 8}, {"", 1},
	} {
		f.Add(seed.value, seed.width)
	}
	f.Fuzz(func(t *testing.T, value string, width uint8) {
		if len(value) > 2048 {
			t.Skip()
		}
		value = SanitizeInline(value)
		avail := max(int(width), 1)
		got := Truncate(value, avail)
		if !utf8.ValidString(got) {
			t.Fatalf("Truncate(%+q, %d) returned invalid UTF-8: %+q", value, avail, got)
		}
		if cells := ansi.StringWidth(got); cells > avail {
			t.Fatalf("Truncate(%+q, %d)=%+q occupies %d cells", value, avail, got, cells)
		}
		if ansi.StringWidth(value) <= avail && got != value {
			t.Fatalf("Truncate(%+q, %d) modified string that already fits: %+q", value, avail, got)
		}
	})
}
