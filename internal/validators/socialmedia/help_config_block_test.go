// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/detector"
)

// The configuration example that `ferret-scan --help SOCIAL_MEDIA` prints is there to be copied into a
// file and used, and nothing tested it, so it drifted (#1226). Until #1226, copied into a file, --config
// refused it ("yaml: line 5: found unknown escape character": 19 double-quoted values held a single
// backslash). With the quoting repaired it loaded, but its nine <platform>_patterns keys were each
// reported as an unknown config key and ignored, so it detected nothing, while the text above it said the
// validator works without configuration.
//
// These tests take the block from the help text itself, GetCheckInfo().ConfigurationInfo, which the help
// system prints as it is (internal/help/help.go), never from a copy. They load it with the loader --config
// uses and scan with the result, so a key the validator does not read, a value the loader refuses, or a
// pattern that stops matching fails here instead of in a user's terminal.

// helpConfigBlocks returns every fenced block in the CONFIGURATION text, in order.
func helpConfigBlocks(t *testing.T) []string {
	t.Helper()
	text := NewValidator().GetCheckInfo().ConfigurationInfo
	var blocks []string
	var cur []string
	in := false
	for _, line := range strings.SplitAfter(text, "\n") {
		if strings.HasPrefix(line, "```") {
			if in {
				blocks = append(blocks, strings.Join(cur, ""))
				cur = nil
			}
			in = !in
			continue
		}
		if in {
			cur = append(cur, line)
		}
	}
	if in {
		t.Fatalf("ConfigurationInfo has a fence that is never closed:\n%s", text)
	}
	if len(blocks) == 0 {
		t.Fatalf("ConfigurationInfo has no fenced configuration block:\n%s", text)
	}
	return blocks
}

// loadHelpBlock writes block to a file and loads it as --config does (config.LoadConfigStrict).
func loadHelpBlock(t *testing.T, block string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ferret.yaml")
	if err := os.WriteFile(path, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfigStrict(path)
	if err != nil {
		t.Fatalf("the block --help SOCIAL_MEDIA prints does not load: %v\n"+
			"(in a double-quoted YAML value every backslash of a pattern is written twice)\n%s", err, block)
	}
	return cfg
}

// configuredHelpValidator loads block and configures a validator with it, failing on any warning the
// CLI would print for it.
func configuredHelpValidator(t *testing.T, block string) (*Validator, map[string]any) {
	t.Helper()
	cfg := loadHelpBlock(t, block)

	// Only validators.social_media: then the two warning sources checked below are all of them.
	var tree map[string]any
	if err := yaml.Unmarshal([]byte(block), &tree); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	sections, _ := tree["validators"].(map[string]any)
	if len(tree) != 1 || len(sections) != 1 || sections["social_media"] == nil {
		t.Fatalf("the block sets more than validators.social_media (top level %v, validators %v); "+
			"this test checks the warnings of that section only, so extend it for the new one", sortedKeys(tree), sortedKeys(sections))
	}

	if len(cfg.UnknownKeys) != 0 {
		t.Errorf("the block loads with %d unknown-key warning(s), each an ignored value: %v\n"+
			"(the validator reads validators.social_media.platform_patterns.<platform>)", len(cfg.UnknownKeys), cfg.UnknownKeys)
	}

	v := NewValidator()
	v.Configure(cfg)
	if w := v.ConfigWarnings(); len(w) != 0 {
		t.Errorf("the block configures SOCIAL_MEDIA with %d warning(s): %v", len(w), w)
	}
	patterns, _ := cfg.Validators["social_media"]["platform_patterns"].(map[string]any)
	if len(patterns) == 0 {
		t.Fatalf("the block lists no platform_patterns, so SOCIAL_MEDIA detects nothing with it")
	}
	return v, patterns
}

// helpBlockURLs holds profile URLs, per platform, that the block must detect: at least one for every
// pattern it lists. The handles are made up.
var helpBlockURLs = map[string][]struct {
	url   string
	slash bool // also try it with a trailing slash, which is not part of the match
}{
	"linkedin": {
		{"https://www.linkedin.com/in/zzrowan4821", true},
		{"https://linkedin.com/in/zzrowan4821", true},
		{"https://www.linkedin.com/company/zzrowan4821", true},
		{"https://www.linkedin.com/pub/zz-rowan/48/21/a1", false}, // its class takes the slash
	},
	"twitter": {
		{"https://twitter.com/zzrowan4821", true},
		{"https://www.twitter.com/zzrowan4821", true},
		{"https://x.com/zzrowan4821", true},
	},
	"github": {
		{"https://github.com/zzrowan4821", true},
		{"https://www.github.com/zzrowan4821", true},
		{"https://github.com/zzrowan4821/zzproject", true},
		{"https://zzrowan4821.github.io", true},
	},
	"facebook": {
		{"https://www.facebook.com/zzrowan4821", true},
		{"https://facebook.com/zzrowan4821", true},
		{"https://fb.com/zzrowan4821", true},
		{"https://www.facebook.com/profile.php?id=100000000004821", false},
	},
	"instagram": {
		{"https://www.instagram.com/zzrowan4821", true},
		{"https://instagram.com/zzrowan4821", true},
		{"https://instagr.am/zzrowan4821", true},
	},
	"youtube": {
		{"https://www.youtube.com/@zzrowan4821", true},
		{"https://youtube.com/@zzrowan4821", true},
		{"https://www.youtube.com/channel/UCzzrowan4821", true},
	},
	"tiktok": {
		{"https://www.tiktok.com/@zzrowan4821", true},
		{"https://tiktok.com/@zzrowan4821", true},
		{"https://www.tiktok.com/t/ZZ4821ab", true},
	},
	"discord": {
		{"https://discord.gg/zzrowan4821", true},
		{"https://www.discord.gg/zzrowan4821", true},
		{"https://discord.com/users/100000000000004821", true},
	},
	"reddit": {
		{"https://www.reddit.com/user/zzrowan4821", true},
		{"https://reddit.com/u/zzrowan4821", true},
		{"https://www.reddit.com/r/zzrowan4821", true},
	},
}

// helpBlockDecoys must not be reported with the block: platform system pages, the documentation and
// API hosts of a platform (a pattern without its protocol matches them), an e-mail address, and the
// handle the block's own allowlist example names.
var helpBlockDecoys = []string{
	"Home: https://twitter.com/home and settings at https://x.com/settings",
	"Settings: https://github.com/settings",
	"Login: https://www.facebook.com/login and https://www.facebook.com/groups",
	"Explore: https://www.instagram.com/explore",
	"Video: https://www.youtube.com/watch?v=zzrowan4821",
	"Explore: https://www.tiktok.com/explore",
	"Help: https://discord.gg/help",
	"Settings: https://www.reddit.com/settings",
	"Feed: https://www.linkedin.com/feed/",
	"Read https://docs.github.com/en/get-started and https://api.github.com/repos/zzrowan4821/zzproject",
	"Help: https://help.instagram.com/581066165581870 and https://help.x.com/en/using-x",
	"Without a protocol: linkedin.com/in/zzrowan4821 and github.com/zzrowan4821",
	"Mail zz.rowan@example.com today.",
	"Follow @zzrowan4821 for news.",
	"Company: https://twitter.com/companybrand and https://x.com/companybrand",
}

// TestHelpConfigBlockLoadsWithoutWarning: the block loads through the --config loader, sets only
// validators.social_media, and produces no unknown-key and no config-value warning.
func TestHelpConfigBlockLoadsWithoutWarning(t *testing.T) {
	for i, block := range helpConfigBlocks(t) {
		v, patterns := configuredHelpValidator(t, block)
		if got, want := len(v.compiledPatterns), len(patterns); got != want {
			t.Errorf("block %d: %d of its %d platforms compiled", i, got, want)
		}
		for platform, raw := range patterns {
			list, _ := raw.([]any)
			for j, p := range list {
				// A pattern without the protocol matches the URL a protocol pattern of the same platform
				// matches, and both are reported (#1227); it also matches a platform's docs and API hosts.
				if s, _ := p.(string); !strings.HasPrefix(s, "(?i)https?://") {
					t.Errorf("block %d: platform_patterns.%s[%d] = %q does not start with (?i)https?://, as the "+
						"block's comment says every pattern does", i, platform, j, s)
				}
			}
		}
	}
}

// TestHelpConfigBlockDetectsEveryPlatformItLists scans, with the block, one line per profile URL in
// helpBlockURLs: each is reported once, as its platform, with the URL as its text. Every pattern the
// block lists must match one of those URLs, and on each line exactly one pattern of the whole block may
// match, so no URL is reported twice, by two patterns of one platform (#1227) or under another
// platform's name (a bare @handle pattern claims the @name of youtube.com/@name).
func TestHelpConfigBlockDetectsEveryPlatformItLists(t *testing.T) {
	for i, block := range helpConfigBlocks(t) {
		v, patterns := configuredHelpValidator(t, block)

		used := map[string][]bool{}
		for platform := range patterns {
			used[platform] = make([]bool, len(v.compiledPatterns[platform]))
		}

		for platform := range patterns {
			urls, ok := helpBlockURLs[platform]
			if !ok {
				t.Errorf("block %d lists platform %q, which has no URL in helpBlockURLs; add some. A "+
					"<platform>_patterns spelling should be the bare name: platform_keywords is keyed by it",
					i, platform)
				continue
			}
			want := v.getPlatformDisplayName(platform)
			for _, u := range urls {
				lines := []string{"Profile: " + u.url, "You can reach me at " + u.url + " most weekdays."}
				if u.slash {
					lines = append(lines, "Profile: "+u.url+"/")
				}
				for _, line := range lines {
					// Exactly one pattern of the whole block matches the line.
					var hits []string
					for p, compiled := range v.compiledPatterns {
						for j, re := range compiled {
							if re.MatchString(line) {
								hits = append(hits, p)
								if p == platform {
									used[p][j] = true
								}
							}
						}
					}
					if len(hits) != 1 {
						t.Errorf("block %d: %d patterns match %q (platforms %v); want exactly one, or the URL is "+
							"reported twice", i, len(hits), line, hits)
					}

					got, err := v.ValidateContent(line, "profiles.txt")
					if err != nil {
						t.Fatalf("ValidateContent(%q): %v", line, err)
					}
					if len(got) != 1 || got[0].Type != want || got[0].Text != u.url {
						t.Errorf("block %d: %q is reported as %s, want one %s finding with the text %q",
							i, line, describeMatches(got), want, u.url)
					}
				}
			}
		}

		for platform, flags := range used {
			for j, hit := range flags {
				if !hit && helpBlockURLs[platform] != nil {
					t.Errorf("block %d: platform_patterns.%s[%d] matches none of its URLs in helpBlockURLs; add one",
						i, platform, j)
				}
			}
		}

		for _, line := range helpBlockDecoys {
			got, err := v.ValidateContent(line, "profiles.txt")
			if err != nil {
				t.Fatalf("ValidateContent(%q): %v", line, err)
			}
			if len(got) != 0 {
				t.Errorf("block %d: decoy %q is reported as %s, want nothing", i, line, describeMatches(got))
			}
		}
	}
}

func describeMatches(ms []detector.Match) string {
	if len(ms) == 0 {
		return "nothing"
	}
	parts := make([]string, 0, len(ms))
	for _, m := range ms {
		parts = append(parts, m.Type+" "+m.Text)
	}
	return strings.Join(parts, "; ")
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
