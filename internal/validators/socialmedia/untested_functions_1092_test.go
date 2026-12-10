// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import (
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
)

// Tests for the functions of this package that no earlier test executed
// (#1092, second pass).

// debugSink is a writer safe for concurrent use that keeps what it is given.
type debugSink struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *debugSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *debugSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func debugObs() (observability.Observer, *debugSink) {
	sink := &debugSink{}
	return observability.New(true, sink), sink
}

// The platform-specific checks below run for the three platforms no earlier test
// reached. Production calls them through validatePlatformSpecific, which the
// confidence calculation uses for every match; the tables pass the match in
// lower case, as validatePlatformSpecific does.

func TestValidateTikTokSpecific(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		match string
		want  bool
	}{
		// Profile handles: 2 to 24 characters of letters, digits, dots, underscores.
		{"tiktok.com/@some.creator", true},
		{"tiktok.com/@some.creator/video/1", true},
		{"tiktok.com/@ab", true},
		{"tiktok.com/@" + strings.Repeat("a", 24), true},
		{"tiktok.com/@a", false},
		{"tiktok.com/@", false},
		{"tiktok.com/@" + strings.Repeat("a", 25), false},
		{"tiktok.com//@someone", false},
		{"tiktok.com/@.hidden", false},
		{"tiktok.com/@trailing.", false},
		{"tiktok.com/@dou..ble", false},
		{"tiktok.com/@bad-name", false},
		// Short links: 8 to 12 letters or digits.
		{"tiktok.com/t/zmabcdefgh1", true},
		{"tiktok.com/t/" + strings.Repeat("a", 8), true},
		{"tiktok.com/t/" + strings.Repeat("a", 12), true},
		{"tiktok.com/t/" + strings.Repeat("a", 7), false},
		{"tiktok.com/t/" + strings.Repeat("a", 13), false},
		{"tiktok.com/t/abcd_efg", false},
		{"tiktok.com/t/", false},
		// A handle is checked before a short link when both appear.
		{"tiktok.com/@a/t/abcdefgh", false},
		// Neither form: nothing to object to.
		{"tiktok.com/discover", true},
		{"tiktok.com", true},
	}
	for _, tc := range cases {
		if got := v.validateTikTokSpecific(tc.match, strings.ToLower(tc.match)); got != tc.want {
			t.Errorf("validateTikTokSpecific(%q) = %v, want %v", tc.match, got, tc.want)
		}
	}
}

func TestValidateDiscordSpecific(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		match string
		want  bool
	}{
		// Invites: 6 to 10 letters or digits.
		{"discord.gg/abcdef", true},
		{"discord.gg/" + strings.Repeat("a", 10), true},
		{"discord.gg/abcdefgh/extra", true},
		{"discord.gg/" + strings.Repeat("a", 5), false},
		{"discord.gg/" + strings.Repeat("a", 11), false},
		{"discord.gg/abc-def", false},
		{"discord.gg/", false},
		// User profiles: a 17 to 19 digit id.
		{"discord.com/users/" + strings.Repeat("1", 17), true},
		{"discord.com/users/" + strings.Repeat("1", 19), true},
		{"discord.com/users/" + strings.Repeat("1", 16), false},
		{"discord.com/users/" + strings.Repeat("1", 20), false},
		{"discord.com/users/" + strings.Repeat("1", 16) + "x", false},
		{"discord.com/users/", false},
		// Neither form.
		{"discord.com/channels/1", true},
		{"discord.com", true},
	}
	for _, tc := range cases {
		if got := v.validateDiscordSpecific(tc.match, strings.ToLower(tc.match)); got != tc.want {
			t.Errorf("validateDiscordSpecific(%q) = %v, want %v", tc.match, got, tc.want)
		}
	}
}

func TestValidateRedditSpecific(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		match string
		want  bool
	}{
		// Users, /u/ and /user/: 3 to 20 letters, digits, underscores, hyphens; no leading or trailing hyphen.
		{"reddit.com/u/abc", true},
		{"reddit.com/user/some_user", true},
		{"reddit.com/u/a-b", true},
		{"reddit.com/u/" + strings.Repeat("a", 20), true},
		{"reddit.com/u/ab", false},
		{"reddit.com/u/" + strings.Repeat("a", 21), false},
		{"reddit.com/u/-abc", false},
		{"reddit.com/u/abc-", false},
		{"reddit.com/u/ab.c", false},
		{"reddit.com/u/", false},
		{"reddit.com/user/", false},
		// Subreddits: 2 to 21 letters, digits, underscores.
		{"reddit.com/r/golang", true},
		{"reddit.com/r/go", true},
		{"reddit.com/r/" + strings.Repeat("a", 21), true},
		{"reddit.com/r/a", false},
		{"reddit.com/r/" + strings.Repeat("a", 22), false},
		{"reddit.com/r/go-lang", false},
		{"reddit.com/r/", false},
		// A user path is judged before a subreddit path in the same match.
		{"reddit.com/u/ab/r/golang", false},
		{"reddit.com/u/abc/r/a", true},
		// Neither form.
		{"reddit.com/", true},
		{"reddit.com/best", true},
	}
	for _, tc := range cases {
		if got := v.validateRedditSpecific(tc.match, strings.ToLower(tc.match)); got != tc.want {
			t.Errorf("validateRedditSpecific(%q) = %v, want %v", tc.match, got, tc.want)
		}
	}
}

// validatePlatformSpecific routes by platform name, with or without the
// "_patterns" suffix, and lower-cases the match first.
func TestValidatePlatformSpecificRoutesTheThreePlatforms(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		platform string
		good     string
		bad      string
	}{
		{"tiktok", "https://TikTok.com/@some.creator", "https://tiktok.com/@a"},
		{"tiktok_patterns", "https://tiktok.com/t/zmabcdefgh1", "https://tiktok.com/t/abc"},
		{"discord", "discord.gg/AbCdEfGh", "discord.gg/abc"},
		{"discord_patterns", "https://discord.com/users/12345678901234567", "https://discord.com/users/123"},
		{"reddit", "https://reddit.com/u/Some_User", "https://reddit.com/u/ab"},
		{"reddit_patterns", "https://reddit.com/r/golang", "https://reddit.com/r/a"},
	}
	for _, tc := range cases {
		if !v.validatePlatformSpecific(tc.good, tc.platform) {
			t.Errorf("validatePlatformSpecific(%q, %q) = false, want true", tc.good, tc.platform)
		}
		if v.validatePlatformSpecific(tc.bad, tc.platform) {
			t.Errorf("validatePlatformSpecific(%q, %q) = true, want false", tc.bad, tc.platform)
		}
	}
	// An unknown platform has no specific rule.
	if !v.validatePlatformSpecific("https://example.com/@a", "unlisted") {
		t.Error("an unlisted platform must pass the platform-specific check")
	}
}

// The same rules decide the reported findings: a scan with the shipped config
// records platform_specific_validation false for a malformed TikTok short link,
// Discord invite or id, Reddit user name and subreddit, and true for a
// well-formed one. The malformed TikTok short link also scores lower (82 against
// 100); the others are held at the 100 ceiling by their other checks.
func TestPlatformSpecificValidationReachesTheReportedFindings(t *testing.T) {
	v := configuredValidator(t)

	type finding struct {
		conf     float64
		specific bool
	}
	scan := func(t *testing.T, text, wantText string) finding {
		t.Helper()
		matches, err := v.ValidateContent(text, "notes.txt")
		if err != nil {
			t.Fatalf("ValidateContent(%q): %v", text, err)
		}
		for _, m := range matches {
			if m.Text != wantText {
				continue
			}
			checks, ok := m.Metadata["validation_checks"].(map[string]bool)
			if !ok {
				t.Fatalf("match %q has no validation_checks: %v", m.Text, m.Metadata)
			}
			return finding{m.Confidence, checks["platform_specific_validation"]}
		}
		t.Fatalf("no match with text %q in %+v", wantText, matches)
		return finding{}
	}

	cases := []struct{ name, good, bad string }{
		{"tiktok short link", "https://tiktok.com/t/ZMabcdefgh1", "https://tiktok.com/t/abc"},
		{"discord invite", "https://discord.gg/abcdefgh", "https://discord.gg/abc"},
		{"discord user", "https://discord.com/users/12345678901234567", "https://discord.com/users/123"},
		{"reddit user", "https://reddit.com/u/some_user", "https://reddit.com/u/ab"},
		{"reddit subreddit", "https://reddit.com/r/golang", "https://reddit.com/r/a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			good := scan(t, "Find us at "+tc.good+" today", tc.good)
			bad := scan(t, "Find us at "+tc.bad+" today", tc.bad)
			if !good.specific || bad.specific {
				t.Errorf("platform_specific_validation: good=%v bad=%v, want true and false", good.specific, bad.specific)
			}
			// Both can sit at the 100 ceiling; the malformed one is never above.
			if bad.conf > good.conf {
				t.Errorf("malformed scored %v, above the well-formed %v", bad.conf, good.conf)
			}
			if tc.name == "tiktok short link" && bad.conf >= good.conf {
				t.Errorf("malformed TikTok short link scored %v, well-formed %v: it must score lower", bad.conf, good.conf)
			}
		})
	}
}

func TestGetPlatformNames(t *testing.T) {
	v := NewValidator()

	got := v.getPlatformNames(map[string][]string{"twitter": {"a"}, "github": nil, "reddit": {}})
	sort.Strings(got)
	if want := []string{"github", "reddit", "twitter"}; !reflect.DeepEqual(got, want) {
		t.Errorf("string map: %v, want %v", got, want)
	}

	got = v.getPlatformNames(map[string][]*regexp.Regexp{"tiktok": {regexp.MustCompile(`x`)}, "discord": nil})
	sort.Strings(got)
	if want := []string{"discord", "tiktok"}; !reflect.DeepEqual(got, want) {
		t.Errorf("regexp map: %v, want %v", got, want)
	}

	for name, in := range map[string]any{
		"empty map": map[string][]string{},
		"nil":       nil,
		"other map": map[string]int{"x": 1},
		"string":    "twitter",
	} {
		if got := v.getPlatformNames(in); len(got) != 0 {
			t.Errorf("%s: %v, want no names", name, got)
		}
	}
}

// Configure names the platforms it loaded and compiled in its debug log through
// getPlatformNames.
func TestConfigureLogsThePlatformsItLoaded(t *testing.T) {
	cfg, err := config.LoadConfig(filepath.Join("..", "..", "..", "config.yaml"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	obs, sink := debugObs()
	v := NewValidator()
	v.SetObserver(obs)
	v.Configure(cfg)

	log := sink.String()
	for _, prefix := range []string{"Successfully loaded patterns for platforms: [", "Successfully compiled patterns for platforms: ["} {
		i := strings.Index(log, prefix)
		if i < 0 {
			t.Fatalf("debug log lacks %q:\n%s", prefix, log)
		}
		line := log[i:]
		line = line[:strings.Index(line, "]")]
		for _, platform := range []string{"tiktok", "discord", "reddit", "twitter"} {
			if !strings.Contains(line, platform) {
				t.Errorf("%q does not name %s", line, platform)
			}
		}
	}
}

// monitorMemoryUsage is a placeholder hook: it writes what it is told through
// the debug channel and keeps no state. ValidateContent calls it for content
// over 50 MB. It starts no goroutine.
func TestMonitorMemoryUsageWritesThroughTheDebugChannel(t *testing.T) {
	t.Run("debug observer", func(t *testing.T) {
		obs, sink := debugObs()
		v := NewValidator()
		v.SetObserver(obs)
		v.monitorMemoryUsage("op_name", map[string]any{"file_path": "big.txt"})

		log := sink.String()
		for _, want := range []string{"Memory monitoring: op_name", "file_path: big.txt"} {
			if !strings.Contains(log, want) {
				t.Errorf("log lacks %q:\n%s", want, log)
			}
		}
	})
	t.Run("no metadata", func(t *testing.T) {
		obs, sink := debugObs()
		v := NewValidator()
		v.SetObserver(obs)
		v.monitorMemoryUsage("bare", nil)
		if log := sink.String(); !strings.Contains(log, "Memory monitoring: bare") || strings.Count(log, "\n") != 1 {
			t.Errorf("log = %q, want just the one operation line", log)
		}
	})
	t.Run("debug off or no observer is silent", func(t *testing.T) {
		sink := &debugSink{}
		v := NewValidator()
		v.SetObserver(observability.New(false, sink))
		v.monitorMemoryUsage("op", map[string]any{"a": 1})
		NewValidator().monitorMemoryUsage("op", map[string]any{"a": 1}) // nil observer
		if sink.String() != "" {
			t.Errorf("debug off but wrote %q", sink.String())
		}
	})
}

// ValidateContent reaches monitorMemoryUsage when the content is over 50 MB. A
// validator with no patterns configured returns before scanning, so the call
// costs one allocation.
func TestValidateContentMonitorsMemoryForContentOver50MB(t *testing.T) {
	obs, sink := debugObs()
	v := NewValidator()
	v.SetObserver(obs)

	matches, err := v.ValidateContent(strings.Repeat("a", 50*1024*1024+1), "huge.txt")
	if err != nil || len(matches) != 0 {
		t.Fatalf("ValidateContent = (%v, %v), want no matches and no error", matches, err)
	}
	log := sink.String()
	for _, want := range []string{"Memory monitoring: large_file_processing", "file_size_mb: 50", "file_path: huge.txt"} {
		if !strings.Contains(log, want) {
			t.Errorf("debug log lacks %q:\n%s", want, log)
		}
	}

	// At exactly 50 MB the hook is not called.
	obs2, sink2 := debugObs()
	v2 := NewValidator()
	v2.SetObserver(obs2)
	if _, err := v2.ValidateContent(strings.Repeat("a", 50*1024*1024), "edge.txt"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sink2.String(), "Memory monitoring") {
		t.Errorf("50 MB exactly must not trigger the hook:\n%s", sink2.String())
	}
}

// contextWindowBounds picks the window of a very long line that keyword scanning
// looks at: the whole line when it fits, else maxWidth bytes centred on the
// match and kept inside the line.
func TestContextWindowBounds(t *testing.T) {
	cases := []struct {
		name                                  string
		lineLen, matchOffset, matchLen, width int
		lo, hi                                int
	}{
		{"line fits", 50, 10, 5, 100, 0, 50},
		{"line exactly the width", 100, 40, 5, 100, 0, 100},
		{"centred in the middle", 1000, 500, 10, 100, 455, 555},
		{"negative offset is clamped to the start", 1000, -5, 10, 100, 0, 100},
		{"match at the start", 1000, 0, 10, 100, 0, 100},
		{"match at the end slides the window back", 1000, 990, 10, 100, 900, 1000},
		{"match longer than the window", 1000, 500, 200, 100, 500, 600},
		{"empty line", 0, 0, 0, 100, 0, 0},
	}
	for _, tc := range cases {
		lo, hi := contextWindowBounds(tc.lineLen, tc.matchOffset, tc.matchLen, tc.width)
		if lo != tc.lo || hi != tc.hi {
			t.Errorf("%s: contextWindowBounds(%d, %d, %d, %d) = [%d, %d), want [%d, %d)",
				tc.name, tc.lineLen, tc.matchOffset, tc.matchLen, tc.width, lo, hi, tc.lo, tc.hi)
		}
		if tc.lineLen > 0 && (lo < 0 || hi > tc.lineLen || lo > hi) {
			t.Errorf("%s: window [%d, %d) is outside the line of %d", tc.name, lo, hi, tc.lineLen)
		}
	}
}
