// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
)

// shippedConfigValidator configures a validator with the repository's root config.yaml, the file whose
// patterns #1227 and #1246 are about, so that the patterns cannot drift from the rules tested here.
func shippedConfigValidator(t *testing.T) *Validator {
	t.Helper()
	cfg, err := config.LoadConfigStrict("../../../config.yaml")
	if err != nil {
		t.Fatalf("root config.yaml does not load: %v", err)
	}
	v := NewValidator()
	v.Configure(cfg)
	if w := v.ConfigWarnings(); len(w) != 0 {
		t.Fatalf("root config.yaml configures SOCIAL_MEDIA with warnings: %v", w)
	}
	return v
}

// scanLines scans content under v and returns "TYPE line:column text" for every finding, sorted.
func scanLines(t *testing.T, v *Validator, content string) []string {
	t.Helper()
	matches, err := v.ValidateContent(content, "in.txt")
	if err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}
	var got []string
	for _, m := range matches {
		got = append(got, fmt.Sprintf("%s %d %s", m.Type, m.LineNumber, m.Text))
	}
	sort.Strings(got)
	return got
}

// #1227: a profile URL written with its protocol is one finding under the shipped config.yaml, the
// finding with the protocol, as under examples/ferret.yaml. A URL written without one is still reported.
func TestShippedConfigReportsOneFindingPerLink(t *testing.T) {
	v := shippedConfigValidator(t)
	tests := []struct {
		name, line string
		want       []string
	}{
		{"twitter with protocol", "Follow https://twitter.com/janeroe_48213 now",
			[]string{"TWITTER 1 https://twitter.com/janeroe_48213"}},
		{"x with protocol", "https://x.com/janeroe_48213",
			[]string{"TWITTER 1 https://x.com/janeroe_48213"}},
		{"linkedin with protocol and www", "Profile: https://www.linkedin.com/in/jane-roe-48213",
			[]string{"LINKEDIN 1 https://www.linkedin.com/in/jane-roe-48213"}},
		{"facebook with protocol", "https://www.facebook.com/jane.roe.48213",
			[]string{"FACEBOOK 1 https://www.facebook.com/jane.roe.48213"}},
		{"instagram with protocol", "https://www.instagram.com/jane_roe_48213",
			[]string{"INSTAGRAM 1 https://www.instagram.com/jane_roe_48213"}},
		{"reddit with protocol", "https://www.reddit.com/user/jane_roe_48213",
			[]string{"REDDIT 1 https://www.reddit.com/user/jane_roe_48213"}},
		{"linkedin without protocol", "linkedin.com/in/sam-poe-55120",
			[]string{"LINKEDIN 1 linkedin.com/in/sam-poe-55120"}},
		{"twitter without protocol", "twitter.com/janeroe_48213",
			[]string{"TWITTER 1 twitter.com/janeroe_48213"}},
		{"two links on one line", "https://twitter.com/janeroe_48213 and https://x.com/samxpoe_55120",
			[]string{"TWITTER 1 https://twitter.com/janeroe_48213", "TWITTER 1 https://x.com/samxpoe_55120"}},
		{"one with and one without a protocol on one line", "https://twitter.com/janeroe_48213 or x.com/samxpoe_55120",
			[]string{"TWITTER 1 https://twitter.com/janeroe_48213", "TWITTER 1 x.com/samxpoe_55120"}},
		{"the same link twice on one line is two values", "twitter.com/janeroe_48213 twitter.com/janeroe_48213",
			[]string{"TWITTER 1 twitter.com/janeroe_48213", "TWITTER 1 twitter.com/janeroe_48213"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanLines(t, v, tc.line); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("line %q\n got %q\nwant %q", tc.line, got, tc.want)
			}
		})
	}
}

// #1246: a pattern without a protocol does not match inside another host name. The links are the eight of
// the issue; every one is reported by no check at all under the shipped config.yaml, alone and together.
func TestShippedConfigIgnoresLinksToOtherHosts(t *testing.T) {
	v := shippedConfigValidator(t)
	links := []string{
		"Watch https://www.netflix.com/title/80100172 tonight",
		"Docs: https://nginx.com/resources/glossary and https://www.linux.com/training",
		"https://wix.com/synthetic-site",
		"https://mytwitter.com/janeroe_48213",
		"https://notlinkedin.com/in/jane-roe-48213",
		"https://unfacebook.com/jane.roe.48213",
		"https://www.dropbox.com/s/abc123synthetic/file.pdf",
		"ID-linkedin.com/in/jane-roe-48213",
		"9instagram.com/jane_roe_48213",
		"see https://labs.example.com/tech-blog/post and https://notreddit.com/user/jane_roe_48213",
	}
	for _, l := range links {
		if got := scanLines(t, v, l); len(got) != 0 {
			t.Errorf("line %q is reported: %q", l, got)
		}
	}
	if got := scanLines(t, v, strings.Join(links, "\n")); len(got) != 0 {
		t.Errorf("the lines together are reported: %q", got)
	}
}

// #1246: what may stand before a protocol-less address, and the sub-domain and www forms. The
// addresses are reported once, and the finding covers www. when it is written.
func TestShippedConfigReportsAddressesBesideOtherBytes(t *testing.T) {
	v := shippedConfigValidator(t)
	const addr = "linkedin.com/in/jane-roe-48213"
	tests := []struct {
		name, line string
		want       []string
	}{
		{"after a space", "see " + addr, []string{"LINKEDIN 1 " + addr}},
		{"after a bracket", "(" + addr + ")", []string{"LINKEDIN 1 " + addr}},
		{"after an equals sign", "url=" + addr, []string{"LINKEDIN 1 " + addr}},
		{"after a colon", "see:" + addr, []string{"LINKEDIN 1 " + addr}},
		{"after a quote", `"` + addr + `"`, []string{"LINKEDIN 1 " + addr}},
		{"after the protocol", "https://" + addr, []string{"LINKEDIN 1 https://" + addr}},
		{"www without a protocol", "www." + addr, []string{"LINKEDIN 1 www." + addr}},
		{"www after a space", "see www." + addr, []string{"LINKEDIN 1 www." + addr}},
		{"a sub-domain of the platform", "https://uk." + addr, []string{"LINKEDIN 1 " + addr}},
		{"www of twitter", "www.twitter.com/janeroe_48213", []string{"TWITTER 1 www.twitter.com/janeroe_48213"}},
		{"www of x", "www.x.com/janeroe_48213", []string{"TWITTER 1 www.x.com/janeroe_48213"}},
		{"www of facebook", "www.facebook.com/jane.roe.48213", []string{"FACEBOOK 1 www.facebook.com/jane.roe.48213"}},
		{"www of instagram", "www.instagram.com/jane_roe_48213", []string{"INSTAGRAM 1 www.instagram.com/jane_roe_48213"}},
		{"www of reddit", "www.reddit.com/user/jane_roe_48213", []string{"REDDIT 1 www.reddit.com/user/jane_roe_48213"}},
		{"a www that is part of a longer host", "awww." + addr, nil},
		// A string in source code or JSON writes a tab or a line break as two bytes; the letter of the
		// escape is not the end of a host name (a second form of the same address is checked too).
		{"after the escape of a line break", `"Candidate\n` + addr + `"`, []string{"LINKEDIN 1 " + addr}},
		{"after the escape of a tab", `"Candidate\t` + addr + `"`, []string{"LINKEDIN 1 " + addr}},
		{"a link after the escape of a tab", `"Candidate\thttps://www.` + addr + `\t555-0100"`,
			[]string{"LINKEDIN 1 https://www." + addr}},
		{"a link after the escape of a line break", `"x\nhttps://www.` + addr + `\n"`,
			[]string{"LINKEDIN 1 https://www." + addr}},
		{"a link glued to a letter", "seehttps://twitter.com/janeroe_48213", []string{"TWITTER 1 https://twitter.com/janeroe_48213"}},
		{"an escaped backslash then a host", `C:\\n` + addr, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanLines(t, v, tc.line); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("line %q\n got %q\nwant %q", tc.line, got, tc.want)
			}
		})
	}
}

// A user's own patterns get the same two rules: a pattern of one platform inside another match of that
// platform is dropped, a partial overlap and a match of another platform are not.
func TestOwnPatternsGetTheSameRules(t *testing.T) {
	cfg := &config.Config{Validators: map[string]map[string]any{"social_media": {
		"platform_patterns": map[string]any{
			"alpha": []any{`(?i)https?://alpha\.example/u/[a-z0-9_]+`, `(?i)alpha\.example/u/[a-z0-9_]+`, `(?i)u/[a-z0-9_]+`},
			"beta":  []any{`(?i)beta\.example/u/[a-z0-9_]+`},
		},
	}}}
	v := NewValidator()
	v.Configure(cfg)
	if w := v.ConfigWarnings(); len(w) != 0 {
		t.Fatalf("warnings: %v", w)
	}
	got := scanLines(t, v, "https://alpha.example/u/jane_roe_48213")
	if len(got) != 1 || !strings.HasSuffix(got[0], "https://alpha.example/u/jane_roe_48213") {
		t.Errorf("one platform, three nested matches: got %q, want the widest only", got)
	}
	// "xalpha.example/u/jane" begins inside another host label: dropped, and so is the "u/jane" of the
	// third pattern? No: that one begins after '/', so it stays and is the only one left.
	got = scanLines(t, v, "xalpha.example/u/jane_roe_48213")
	if len(got) != 1 || !strings.HasSuffix(got[0], " u/jane_roe_48213") {
		t.Errorf("a pattern that begins inside a host label: got %q, want only the match after '/'", got)
	}
}

// dropContainedMatches against the plain quadratic definition, on random spans of three platforms.
func TestDropContainedMatchesAgainstDefinition(t *testing.T) {
	type span struct {
		platform         string
		start, end, pidx int
		id               int
	}
	key := func(s span) (string, int, int, int) { return s.platform, s.start, s.end, s.pidx }
	rng := rand.New(rand.NewSource(1227))
	for round := 0; round < 3000; round++ {
		n := rng.Intn(14)
		var in []span
		for i := 0; i < n; i++ {
			s := rng.Intn(20)
			in = append(in, span{string(rune('a' + rng.Intn(3))), s, s + 1 + rng.Intn(8), rng.Intn(3), i})
		}
		// The definition: a span goes when another of its platform holds it and is wider, or is the same
		// span and ranks before it by pattern index, then by position in the input.
		var want []int
		for i, a := range in {
			gone := false
			for j, b := range in {
				if i == j || a.platform != b.platform || !(b.start <= a.start && a.end <= b.end) {
					continue
				}
				if b.start < a.start || a.end < b.end || b.pidx < a.pidx || b.pidx == a.pidx && j < i {
					gone = true
				}
			}
			if !gone {
				want = append(want, a.id)
			}
		}
		var got []int
		for _, s := range dropContainedMatches(in, key) {
			got = append(got, s.id)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: spans %v\n got %v\nwant %v", round, in, got, want)
		}
	}
}

// Many nested matches on one line are found in a number of steps that does not grow with their square:
// a line of 4,000 matches is read, and the function that drops the nested ones returns the 2,000 wide ones.
func TestDropContainedMatchesOnADenseLine(t *testing.T) {
	type span struct{ start, end int }
	var in []span
	for i := 0; i < 2000; i++ {
		in = append(in, span{i * 40, i*40 + 30}, span{i*40 + 5, i*40 + 20})
	}
	out := dropContainedMatches(in, func(s span) (string, int, int, int) { return "p", s.start, s.end, 0 })
	if len(out) != 2000 {
		t.Fatalf("kept %d, want 2000", len(out))
	}
}

// The column of a finding is the column of the bytes it reports. Findings are placed by text unless the
// validator says where they are, and the first copy of a text on a line gets the column: when that copy
// is dropped (it sits inside another host, or inside a longer match) the copy that stays must keep its own.
func TestKeptCopyKeepsItsOwnColumn(t *testing.T) {
	v := shippedConfigValidator(t)
	const addr = "linkedin.com/in/jane-roe-48213"
	tests := []struct {
		name, line string
		wantStarts []int // 1-based byte columns of the findings, in order
	}{
		{"first copy inside another host", "ID-" + addr + " and " + addr, []int{len("ID-"+addr+" and ") + 1}},
		{"first copy inside a link", "https://" + addr + " and " + addr, []int{1, len("https://"+addr+" and ") + 1}},
		{"second copy inside a link", addr + " and https://" + addr, []int{1, len(addr+" and ") + 1}},
		{"both copies kept", addr + " and " + addr, []int{1, len(addr+" and ") + 1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ms, err := v.ValidateContent(tc.line, "in.txt")
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, m := range ms {
				if m.Context.FullLine[m.StartColumn-1:m.EndColumn-1] != m.Text {
					t.Errorf("columns %d-%d do not hold %q in %q", m.StartColumn, m.EndColumn, m.Text, m.Context.FullLine)
				}
				got = append(got, m.StartColumn)
			}
			sort.Ints(got)
			if !reflect.DeepEqual(got, tc.wantStarts) {
				t.Errorf("line %q: start columns %v, want %v", tc.line, got, tc.wantStarts)
			}
		})
	}
}
