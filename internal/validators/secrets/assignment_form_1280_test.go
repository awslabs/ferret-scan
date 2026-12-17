// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/context"
)

// Tests for #1280, step 2: a password written after `export`, `ENV` or `ARG`, as a YAML list item or
// under a dotted or hyphenated key, got no point from the document type (that is decided once per file
// from the share of plain `key=value` lines), so it stood at 85 MEDIUM and the commit hook let it
// through. The candidate's own line now adds the same 15 points. See assignmentFormBoost.
//
// Every value is made up and every line is assembled with join1280, so that no line of this file holds
// an assignment the scanner reports.

func join1280(parts ...string) string { return strings.Join(parts, "") }

var pw1280 = join1280("Wq7r", "T2mL", "z9vK", "x4pB")

// finding1280 is a SECRETS finding as the tests pin it.
type finding1280 struct {
	text   string
	conf   float64
	boosts bool // validation_checks["assignment_form_boost"]
}

func scan1280(t *testing.T, content, path string) []finding1280 {
	t.Helper()
	ms, err := NewValidator().ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	var out []finding1280
	for _, m := range ms {
		checks, _ := m.Metadata["validation_checks"].(map[string]bool)
		out = append(out, finding1280{m.Text, m.Confidence, checks["assignment_form_boost"]})
	}
	return out
}

// script1280 puts line among commands, so that the file is no `Configuration` document.
func script1280(line string) string {
	return "#!/bin/sh\nset -e\n" + line + "\ncd /srv/app\n./migrate\n./run\n"
}

// Acceptance point 6: each form, in a file whose other lines are commands, is HIGH with the whole value.
func TestAssignmentFormsReachHigh(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	dockerfile := func(l string) string { return "FROM alpine:3.20\nRUN apk add curl\n" + l + "\nCMD [\"/run\"]\n" }
	rows := []struct{ name, path, content string }{
		{"export", "deploy.sh", script1280("export " + key + "=" + pw1280)},
		{"export double quoted", "deploy.sh", script1280("export " + key + `="` + pw1280 + `"`)},
		{"export single quoted", "deploy.sh", script1280("export " + key + "='" + pw1280 + "'")},
		{"export in .env", ".env", "export APP=shop\nexport " + key + "=" + pw1280 + "\n"},
		{"export flag", "deploy.sh", script1280("export -n " + key + "=" + pw1280)},
		{"declare -x", "deploy.sh", script1280("declare -x " + key + "=" + pw1280)},
		{"typeset", "deploy.sh", script1280("typeset -x " + key + "=" + pw1280)},
		{"readonly", "deploy.sh", script1280("readonly " + key + "=" + pw1280)},
		{"local -r", "deploy.sh", script1280("local -r " + key + "=" + pw1280)},
		{"upper case export", "deploy.sh", script1280("EXPORT " + key + "=" + pw1280)},
		{"ENV", "Dockerfile", dockerfile("ENV " + key + "=" + pw1280)},
		{"ENV after another assignment", "Dockerfile", dockerfile("ENV A=1 " + key + "=" + pw1280)},
		{"lower case env", "Dockerfile", dockerfile("env " + key + "=" + pw1280)},
		{"ARG", "Dockerfile", dockerfile("ARG " + key + "=" + pw1280)},
		{"set", "run.bat", "@echo off\r\nset " + key + "=" + pw1280 + "\r\ncd C:\\app\r\nrun.exe\r\n"},
		{"SET", "run.bat", "@echo off\r\nSET " + key + "=" + pw1280 + "\r\ncd C:\\app\r\nrun.exe\r\n"},
		{"dotted key, properties", "application.properties", "server.port=8080\n" + join1280("spring.datasource.", "password") + "=" + pw1280 + "\n"},
		{"dotted key, yaml", "application.yml", join1280("spring.datasource.", "password") + ": " + pw1280 + "\n"},
		{"dotted key among commands", "deploy.sh", script1280(join1280("spring.datasource.", "password") + "=" + pw1280)},
		{"hyphenated key", "settings.ini", join1280("db-", "password") + "=" + pw1280 + "\n"},
		{"list item with = ", "docker-compose.yml", "services:\n  db:\n    image: mysql:8\n    environment:\n      - " + join1280("MYSQL_", "PASSWORD") + "=" + pw1280 + "\n"},
		{"list item among commands", "deploy.sh", script1280("- " + key + "=" + pw1280)},
		{"list item with colon", "notes.txt", "steps:\n- run\n- " + join1280("pass", "word") + ": " + pw1280 + "\n"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := scan1280(t, r.content, r.path)
			var whole *finding1280
			for i := range got {
				if got[i].text == pw1280 {
					whole = &got[i]
				}
			}
			if whole == nil {
				t.Fatalf("no finding with the whole value: %+v", got)
			}
			if whole.conf < 90 {
				t.Errorf("confidence %v, want HIGH (90 or more): %+v", whole.conf, got)
			}
		})
	}
}

// What the boost leaves alone: commands and sentences that merely hold an assignment, comments, and a
// document that already earned its points. (The plain line among commands was one of them until step
// 3 of the issue: see plain_assignment_1280_test.go.)
func TestAssignmentFormBoostDecoys(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	rows := []struct{ name, path, content string }{
		{"command flag", "deploy.sh", script1280("mysql --" + join1280("pass", "word") + "=" + pw1280 + " -u root app")},
		{"assignment after a command", "deploy.sh", script1280("cd /srv/app; " + key + "=" + pw1280)},
		{"word export inside a sentence", "notes.txt", "We export " + join1280("pass", "word") + "=" + pw1280 + " to the vault\n"},
		{"echo export", "deploy.sh", script1280("echo export " + key + "=" + pw1280)},
		{"comment", "deploy.sh", script1280("# export " + key + "=" + pw1280)},
		{"semicolon after the word", "deploy.sh", script1280("export; " + key + "=" + pw1280)},
		{"sentence with a title case word", "notes.txt", "Set " + join1280("pass", "word") + "=" + pw1280 + " in the config\n"},
		{"flag form of a log line", "app.log", "2026-01-01 12:00:00 login user=bob " + join1280("pass", "word") + "=" + pw1280 + " ok\n"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			for _, f := range scan1280(t, r.content, r.path) {
				if f.boosts {
					t.Errorf("%+v carries the assignment-form boost", f)
				}
				if f.conf >= 90 && f.text == pw1280 {
					t.Errorf("the whole value is HIGH (%v); it was MEDIUM before and must stay", f.conf)
				}
			}
		})
	}
}

// A line that holds the form but no secret keyword has no candidate to boost, and a prefix word
// without an assignment is no assignment.
func TestAssignmentFormWithoutKeywordOrAssignment(t *testing.T) {
	for _, line := range []string{
		"export PATH=/usr/local/bin",
		"export APP_NAME=shop",
		"ARG VERSION=1.2.3",
		"set -e",
		"export " + join1280("DB_", "PASSWORD"),
		"ENV " + join1280("DB_", "PASSWORD") + " " + pw1280, // the old form with no `=`
	} {
		for _, f := range scan1280(t, script1280(line), "deploy.sh") {
			t.Errorf("%q: unexpected finding %+v", line, f)
		}
	}
}

// Acceptance point 3: a source file scores as it did. The same lines under a source extension carry no
// boost and none is HIGH.
func TestAssignmentFormBoostSkipsSourceFiles(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	lines := []string{
		"export " + key + "=" + pw1280,
		join1280("spring.datasource.", "password") + "=" + pw1280,
		"- " + key + "=" + pw1280,
		"ENV " + key + "=" + pw1280,
		// Step 3: the plain line, with each delimiter.
		key + "=" + pw1280,
		key + ` = "` + pw1280 + `"`,
		join1280("pass", "word") + `: "` + pw1280 + `"`,
	}
	for _, ext := range []string{"go", "py", "js", "ts", "java", "rb", "php", "cs", "rs", "kt", "scala", "swift", "c", "cpp", "lua", "pl"} {
		for _, l := range lines {
			content := "// head\nfoo()\nbar()\n" + l + "\nbaz()\n"
			for _, f := range scan1280(t, content, "x/file."+ext) {
				if f.boosts {
					t.Errorf(".%s %q: boosted %+v", ext, l, f)
				}
				if f.conf >= 90 {
					t.Errorf(".%s %q: HIGH %+v", ext, l, f)
				}
			}
		}
	}
	// The same line in a shell script is boosted, so the check above is not vacuous.
	got := scan1280(t, "// head\nfoo()\nbar()\n"+lines[0]+"\nbaz()\n", "x/file.sh")
	if len(got) == 0 || !got[0].boosts {
		t.Errorf("a .sh file must get the boost: %+v", got)
	}
}

// A document typed Configuration, Code or JSON has its own points; the boost is never added on top.
func TestAssignmentFormBoostIsNotAddedTwice(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	// Plain lines make the document Configuration: the export line scores as the plain one beside it.
	conf := "A=1\nB=2\nC=3\nexport " + key + "=" + pw1280 + "\n"
	for _, f := range scan1280(t, conf, "settings.env") {
		if f.boosts {
			t.Errorf("a Configuration document must not also get the boost: %+v", f)
		}
	}
}

// A list item whose only keyword is the key above it (a block sequence) is not a candidate the line
// can label: it keeps its score.
func TestAssignmentFormBoostNeedsTheLinesOwnKeyword(t *testing.T) {
	content := "#!/bin/sh\ncd /srv/app\n./run\n" + join1280("pass", "words") + ":\n  - " + pw1280 + "\n"
	for _, f := range scan1280(t, content, "deploy.sh") {
		if f.boosts {
			t.Errorf("a list item with no keyword of its own was boosted: %+v", f)
		}
	}
}

// The boost is one of the +15 a Configuration document adds, so it takes the same part of the cap on
// stacked positive points, and a candidate that was already HIGH does not exceed 100.
func TestAssignmentFormBoostBounds(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	content := "#!/bin/sh\n# production deploy\nexport " + key + "=" + pw1280 + "\n./run\n"
	for _, f := range scan1280(t, content, "prod/deploy.sh") {
		if f.conf > 100 {
			t.Errorf("confidence above 100: %+v", f)
		}
	}
}

// assignmentFormBoost decides from the document type, the file, the line's own keyword and the line's
// shape; each input is pinned alone, on a line that holds the form and a keyword.
func TestAssignmentFormBoostDecision(t *testing.T) {
	v := NewValidator()
	line := "export " + join1280("DB_", "PASSWORD") + "=" + pw1280
	ins := func(docType string) context.ContextInsights { return context.ContextInsights{DocumentType: docType} }
	plain := join1280("DB_", "PASSWORD") + "=" + pw1280
	colon := join1280("pass", "word") + ": " + pw1280
	cases := []struct {
		name, line, path, docType string
		kw                        lineKeywordState
		want                      float64
		// ownValueAt is -1 when every candidate of the line gets the points (see assignmentFormBoost).
		ownValueAt int
	}{
		{"unknown type, script", line, "deploy.sh", "Unknown", lineKeywordPresent, 15, -1},
		{"log type", line, "deploy.sh", "Log", lineKeywordPresent, 15, -1},
		{"no path", line, "", "Unknown", lineKeywordPresent, 15, -1},
		{"Configuration", line, "deploy.sh", "Configuration", lineKeywordPresent, 0, -1},
		{"Code", line, "deploy.sh", "Code", lineKeywordPresent, 0, -1},
		{"JSON", line, "deploy.sh", "JSON", lineKeywordPresent, 0, -1},
		{"source file", line, "x/main.go", "Unknown", lineKeywordPresent, 0, -1},
		{"source file upper case", line, "X/MAIN.PY", "Unknown", lineKeywordPresent, 0, -1},
		{"no keyword", line, "deploy.sh", "Unknown", lineKeywordAbsent, 0, -1},
		{"keyword not decided", line, "deploy.sh", "Unknown", lineKeywordUnknown, 0, -1},
		{"joined stem only", "export " + join1280("API", "KEY") + "=" + pw1280, "deploy.sh", "Unknown", lineKeywordAbsent, 15, -1},
		// Step 3: the plain line. With `=` every candidate of the line, with `:` the value of the key.
		{"plain line", plain, "deploy.sh", "Unknown", lineKeywordPresent, 15, -1},
		{"plain line, indented", "\t" + plain, "deploy.sh", "Unknown", lineKeywordPresent, 15, -1},
		{"plain line, joined stem only", join1280("API", "KEY") + "=" + pw1280, "deploy.sh", "Unknown", lineKeywordAbsent, 15, -1},
		{"plain line with a colon", colon, "runbook.md", "Unknown", lineKeywordPresent, 15, len(join1280("pass", "word")) + 2},
		{"plain line with a colon, indented", "  " + colon, "runbook.md", "Unknown", lineKeywordPresent, 15, len(join1280("pass", "word")) + 4},
		{"plain line, Configuration", plain, "deploy.sh", "Configuration", lineKeywordPresent, 0, -1},
		{"plain line, Code", plain, "deploy.sh", "Code", lineKeywordPresent, 0, -1},
		{"plain line, JSON", colon, "deploy.sh", "JSON", lineKeywordPresent, 0, -1},
		{"plain line, source file", plain, "x/settings.py", "Unknown", lineKeywordPresent, 0, -1},
		{"plain line, no keyword", plain, "deploy.sh", "Unknown", lineKeywordAbsent, 0, -1},
		{"plain line, keyword not decided", plain, "deploy.sh", "Unknown", lineKeywordUnknown, 0, -1},
		{"an assignment after a command", "cd /srv/app; " + plain, "deploy.sh", "Unknown", lineKeywordPresent, 0, -1},
		{"a command flag", "mysql --" + join1280("pass", "word") + "=" + pw1280, "deploy.sh", "Unknown", lineKeywordPresent, 0, -1},
	}
	for _, c := range cases {
		got, at := v.assignmentFormBoost(c.line, c.path, ins(c.docType), c.kw)
		if got != c.want || at != c.ownValueAt {
			t.Errorf("%s: boost %v for the value at %d, want %v at %d", c.name, got, at, c.want, c.ownValueAt)
		}
	}
}

// The boost is exactly the 15 points of a Configuration document. A value that scores under 85 shows
// it: a passphrase of four words is 70 in an assignment that follows a command, which is no form, and
// 85 after `export` and on a plain line, as it is 85 in a Configuration document. (A value that is 85
// or more reaches 100 either way.) The fixture was a command substitution until #1303: that is one
// reference and nothing else, and is not reported.
func TestAssignmentFormBoostIsFifteenPoints(t *testing.T) {
	val := `"correct horse battery staple"`
	conf := func(line string) float64 {
		got := scan1280(t, script1280(line), "deploy.sh")
		if len(got) != 1 {
			t.Fatalf("%q: findings %+v, want one", line, got)
		}
		return got[0].conf
	}
	key := join1280("DB_", "PASSWORD")
	unboosted := conf("cd /srv/app; " + key + "=" + val)
	for name, line := range map[string]string{"export": "export " + key + "=" + val, "plain": key + "=" + val} {
		boosted := conf(line)
		if boosted-unboosted != 15 {
			t.Errorf("%s line %v, an assignment after a command %v: the difference is %v, want 15", name, boosted, unboosted, boosted-unboosted)
		}
		if boosted >= 90 {
			t.Errorf("%s line: a four-word passphrase must not become HIGH: %v", name, boosted)
		}
	}
	// In a Configuration document the same line scores the same, from the document's points.
	settings := "APP_ENV=prod\nAPP_NAME=shop\n" + key + "=" + val + "\n"
	if got := scan1280(t, settings, "settings.env"); len(got) != 1 || got[0].conf != unboosted+15 || got[0].boosts {
		t.Errorf("in a Configuration document: %+v, want one finding at %v from the document's points", got, unboosted+15)
	}
}

// A value that runs on through a glued `#` is reported whole, at the confidence grownConfidence gives
// the whole value, and that score gets the points of the form too: the head alone scores 85 under the
// points and the whole value 100 (#1271's grown span, #1280).
func TestAssignmentFormBoostReachesAGrownValue(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	value := join1280("Tr0ub4dor", "#abc")
	rows := []struct{ name, path, content string }{
		{"export", "deploy.sh", script1280("export " + key + "=" + value)},
		{"export quoted", "deploy.sh", script1280("export " + key + `="` + value + `"`)},
		{"ENV", "Dockerfile", "FROM alpine:3.20\nRUN apk add curl\nENV " + key + "=" + value + "\nCMD [\"/run\"]\n"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := scan1280(t, r.content, r.path)
			if len(got) != 1 || got[0].text != value {
				t.Fatalf("findings %+v, want the whole value %q alone", got, value)
			}
			if got[0].conf < 90 || !got[0].boosts {
				t.Errorf("the grown value reports %v (boost %v), want HIGH with the boost", got[0].conf, got[0].boosts)
			}
		})
	}
}

// A list item whose keyword is on the key above it, not on its own line, keeps the score it has
// without #1280: the governing key labels the value for the scoring of the candidate, but the points
// are for a line that carries its own keyword.
func TestAssignmentFormBoostIgnoresTheGoverningKey(t *testing.T) {
	for _, head := range []string{join1280("api_", "keys:"), join1280("pass", "words:"), join1280("tok", "ens:")} {
		for _, row := range []struct {
			item string
			want float64
		}{
			{"  - name=" + pw1280, 85},
			{"  - value: " + pw1280, 70},
		} {
			content := "#!/bin/sh\nset -e\ncd /srv\n./migrate\n./run\n" + head + "\n" + row.item + "\n"
			got := scan1280(t, content, "deploy.sh")
			if len(got) != 1 {
				t.Fatalf("%q %q: findings %+v, want one", head, row.item, got)
			}
			if got[0].boosts || got[0].conf != row.want {
				t.Errorf("%q %q: confidence %v (boost %v), want %v with no boost", head, row.item, got[0].conf, got[0].boosts, row.want)
			}
		}
	}
}
