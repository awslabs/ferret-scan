// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/context"
)

// Tests for #1280, step 3: a password on a plain `KEY=value` line stood at 85 MEDIUM wherever the
// file's other lines were commands or prose, because the 15 points of a Configuration document are
// decided once per file from the share of such lines. `DB_PASSWORD=<password>` among the commands of a
// deploy script is the commonest way a password stands in a script, and the commit hook, which blocks
// on HIGH, let it through. The candidate's own line now adds the points, as it does for `export`,
// `ENV` and the other forms of step 2. See assignmentFormBoost.
//
// The helpers (join1280, pw1280, scan1280, script1280) are in assignment_form_1280_test.go. Every value
// is made up and every line is assembled, so that no line of this file holds an assignment the scanner
// reports.

// prose1280 puts line in a runbook whose other lines are sentences, so that the file is no
// `Configuration` document and holds none of the words that add points of their own.
func prose1280(line string) string {
	return "Runbook\n\nRestart the worker when the queue is full.\nCheck the dashboard for errors.\nPage the on-call if it stays red.\n\n" +
		line + "\n\nThen close the ticket.\n"
}

// The acceptance row of the issue (`script/deploy.sh`) and the ways the same line is written: the
// whole value is HIGH and carries the boost.
func TestPlainAssignmentReachesHigh(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	word := join1280("pass", "word")
	rows := []struct{ name, path, content string }{
		{"the issue's script", "deploy.sh", "#!/bin/sh\nset -e\n" + key + "=" + pw1280 + "\ncd /srv/app\n./migrate\n./run\n"},
		{"double quoted", "deploy.sh", script1280(key + `="` + pw1280 + `"`)},
		{"single quoted", "deploy.sh", script1280(key + "='" + pw1280 + "'")},
		{"indented in a function", "deploy.sh", script1280("    " + key + "=" + pw1280)},
		{"indented with a tab", "deploy.sh", script1280("\t" + key + "=" + pw1280)},
		{"lower-case key", "deploy.sh", script1280(join1280("db_", "password") + "=" + pw1280)},
		{"token key", "deploy.sh", script1280(join1280("GITHUB_", "TOKEN") + "=" + pw1280)},
		{"joined stem", "deploy.sh", script1280(join1280("API", "KEY") + "=" + pw1280)},
		{"before a command", "deploy.sh", script1280(key + "=" + pw1280 + " ./run.sh")},
		{"before a comment", "deploy.sh", script1280(key + "=" + pw1280 + "  # rotate monthly")},
		{"before a semicolon", "deploy.sh", script1280(key + "=" + pw1280 + "; export " + key)},
		{"second assignment of a line that starts with one", "deploy.sh", script1280("APP_ENV=prod " + key + "=" + pw1280 + " ./run.sh")},
		{"blanks around the sign", "deploy.cfg", script1280(join1280("db_", "password") + " = " + pw1280)},
		{"bash script", "deploy.bash", script1280(key + "=" + pw1280)},
		{"script with no extension", "deploy", script1280(key + "=" + pw1280)},
		{"envrc", ".envrc", "use flake\nlayout node\nwatch_file flake.nix\nPATH_add bin\n" + key + "=" + pw1280 + "\n"},
		{"batch file, CRLF", "run.cmd", "@echo off\r\ncd C:\\app\r\n" + key + "=" + pw1280 + "\r\nmigrate.exe\r\nrun.exe\r\n"},
		{"runbook, a line of a code block", "runbook.md", prose1280(key + "=" + pw1280)},
		{"runbook, a label and its value", "runbook.md", prose1280("P" + word[1:] + ": " + pw1280)},
		{"runbook, a label and its quoted value", "runbook.txt", prose1280(word + `: "` + pw1280 + `"`)},
		{"runbook, a label, blanks and its value", "runbook.txt", prose1280(word + " :   " + pw1280)},
		{"runbook, a label, a tab and its quoted value", "runbook.txt", prose1280(word + ":\t'" + pw1280 + "'")},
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
			if whole.conf < 90 || !whole.boosts {
				t.Errorf("confidence %v (boost %v), want HIGH with the boost: %+v", whole.conf, whole.boosts, got)
			}
		})
	}
}

// A `:` after the first word of a line is also a label in prose, the scheme of a URL, the level of a
// log line and a drive letter. On such a line only the value of that first key gets the points: an
// assignment further along the line keeps the score it had. The last rows are not plain lines at all.
func TestPlainAssignmentLeavesTheseAlone(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	word := join1280("pass", "word")
	rows := []struct{ name, path, content string }{
		{"label, then an assignment", "runbook.md", prose1280("Example: " + word + "=" + pw1280)},
		{"label, then a quoted assignment", "runbook.md", prose1280(`Example: ` + word + `="` + pw1280 + `"`)},
		{"note, then an assignment with a colon", "runbook.md", prose1280("Note: the " + word + ": " + pw1280)},
		{"URL with a query", "runbook.md", prose1280("https://example.com/reset?" + word + "=" + pw1280)},
		{"log level", "worker.txt", prose1280("INFO: login user=bob " + word + "=" + pw1280 + " ok")},
		{"drive letter", "run.txt", prose1280(`C:\app\tool.exe --` + word + "=" + pw1280)},
		{"assignment after a command", "deploy.sh", script1280("cd /srv/app; " + key + "=" + pw1280)},
		{"command flag", "deploy.sh", script1280("mysql --" + word + "=" + pw1280 + " -u root app")},
		{"comment", "deploy.sh", script1280("# " + key + "=" + pw1280)},
		{"echo", "deploy.sh", script1280("echo " + key + "=" + pw1280)},
		{"Dockerfile RUN", "Dockerfile", "FROM alpine:3.20\nRUN apk add curl\nRUN " + key + "=" + pw1280 + " ./configure\nCMD [\"/run\"]\n"},
		{"PowerShell variable", "deploy.ps1", "$ErrorActionPreference = 'Stop'\nSet-Location C:\\app\n$env:" + key + " = '" + pw1280 + "'\n.\\migrate.exe\n.\\run.exe\n"},
		{"sentence", "runbook.md", prose1280("Set " + word + "=" + pw1280 + " in the config")},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := scan1280(t, r.content, r.path)
			if len(got) == 0 {
				t.Fatalf("no finding: the row proves nothing")
			}
			for _, f := range got {
				if f.boosts {
					t.Errorf("%+v carries the boost", f)
				}
				if f.conf >= 90 {
					t.Errorf("%+v is HIGH; it was MEDIUM before and must stay", f)
				}
			}
		})
	}
}

// A plain line that holds a secret word and no credential reported nothing before, and reports
// nothing now: the points are added to a candidate, and none of these lines has one.
func TestPlainAssignmentWithoutACredentialReportsNothing(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	for _, line := range []string{
		key + `="$OTHER_` + join1280("PASS", "WORD") + `"`,
		key + `="${OTHER_` + join1280("PASS", "WORD") + `}"`,
		key + `="$(vault read -field=x secret/db)"`,
		key + `=""`,
		key + "=<your-" + join1280("pass", "word") + ">",
		key + "=CHANGE_ME_NOW",
		join1280("PASSWORD", "_FILE") + "=/run/secrets/db-" + join1280("pass", "word"),
		join1280("PASSWORD", "_FILE") + `="$HOME/.pgpass"`,
		join1280("PASSWORD", "_MIN_LENGTH") + "=12",
		join1280("TOKEN", "_EXPIRY") + "=3600",
		join1280("TOKEN", "_URL") + `="https://auth.example.com/oauth/` + tok1303 + `"`,
		join1280("AUTH", "_ENABLED") + "=true",
		join1280("AUTH", "_HEADER") + `="Authorization: Bearer $TOKEN"`,
		join1280("SESSION", "_SECRET") + "=$(openssl rand -hex 32)",
		join1280("SSL_KEY", "_PATH") + "=/etc/ssl/private/server.key",
		join1280("API", "_VERSION") + "=2024-01-01",
		"APP_NAME=shop",
		"PATH=/usr/local/bin:$PATH",
	} {
		for _, f := range scan1280(t, script1280(line), "deploy.sh") {
			t.Errorf("%q: unexpected finding %+v", line, f)
		}
	}
}

// isValueAt: the candidate is the value when it starts where the value starts, or just past one
// opening quote that stands there. `at` is what assignmentFormBoost returns for a `key: v` line: the
// first byte past the `:` and the blanks after it.
func TestIsValueAt(t *testing.T) {
	for _, c := range []struct {
		line      string
		at, start int
		want      bool
	}{
		{"key: value", 5, 5, true},
		{"key:value", 4, 4, true},
		{`key: "value"`, 5, 6, true},
		{"key: 'value'", 5, 6, true},
		{`key:"value"`, 4, 5, true},
		{`key: "value"`, 5, 5, true},       // a candidate that takes its quote with it
		{`key: ""value`, 5, 7, false},      // two quotes
		{`key: " value"`, 5, 7, false},     // a blank after the quote
		{"key: `value`", 5, 6, false},      // no quote of a value
		{"key: other=value", 5, 11, false}, // an assignment further along
		{"key: a value", 5, 7, false},
		{"key: value", 5, 6, false}, // one past the start, and no quote there
		{"key: value", 5, 4, false}, // before the value
		{"key: value", -1, 5, false},
		{"key: value", -1, -1, false},
		{"key:", 4, 4, false}, // no value
		{"key: ", 5, 5, false},
		{"key: ", 9, 9, false}, // past the line
	} {
		if got := isValueAt(c.line, c.at, c.start); got != c.want {
			t.Errorf("isValueAt(%q, %d, %d) = %v, want %v", c.line, c.at, c.start, got, c.want)
		}
	}
}

// The value of a `key: v` line is found once for the line, past the blanks, so the candidates of a
// line with a megabyte of blanks after its `:` are each asked in constant time: assignmentFormBoost
// returns where the value starts, and isValueAt compares.
func TestPlainAssignmentValueStart(t *testing.T) {
	v := NewValidator()
	word := join1280("pass", "word")
	ins := context.ContextInsights{DocumentType: "Unknown"}
	for _, c := range []struct {
		line string
		want int
	}{
		{word + ":" + pw1280, len(word) + 1},
		{word + ": " + pw1280, len(word) + 2},
		{word + ":\t" + pw1280, len(word) + 2},
		{word + ": \t  " + pw1280, len(word) + 5},
		{word + ` : "` + pw1280 + `"`, len(word) + 3},
		{word + ":", len(word) + 1},
		{word + ":   ", len(word) + 4},
		{word + ":" + strings.Repeat(" ", 1<<20) + pw1280, len(word) + 1 + 1<<20},
	} {
		points, at := v.assignmentFormBoost(c.line, "runbook.md", ins, lineKeywordPresent)
		if points != assignmentFormBoostPoints || at != c.want {
			t.Errorf("%.40q: %v points for the value at %d, want %v at %d", c.line, points, at, assignmentFormBoostPoints, c.want)
		}
	}
}

// The points are the document's, given once: a plain line in a document that is typed Configuration
// carries no boost of its own and scores as it did.
func TestPlainAssignmentIsNotBoostedTwice(t *testing.T) {
	key := join1280("DB_", "PASSWORD")
	conf := "APP_ENV=prod\nAPP_NAME=shop\nAPP_PORT=8080\n" + key + "=" + pw1280 + "\n"
	got := scan1280(t, conf, "settings.env")
	if len(got) != 1 || got[0].boosts || got[0].conf != 100 {
		t.Errorf("findings %+v, want one at 100 with no boost of its own", got)
	}
}

// A value that runs on through a glued `#` is reported whole, and the whole value gets the points of
// its line too (#1268, as for the forms of step 2).
func TestPlainAssignmentBoostReachesAGrownValue(t *testing.T) {
	value := join1280("Tr0ub4dor", "#abc")
	got := scan1280(t, script1280(join1280("DB_", "PASSWORD")+"="+value), "deploy.sh")
	if len(got) != 1 || got[0].text != value {
		t.Fatalf("findings %+v, want the whole value %q alone", got, value)
	}
	if got[0].conf < 90 || !got[0].boosts {
		t.Errorf("the grown value reports %v (boost %v), want HIGH with the boost", got[0].conf, got[0].boosts)
	}
}

// The shape of a line is decided by its head, so a plain line that runs on for 64 KiB is still a
// plain line and its value is still HIGH.
func TestPlainAssignmentLongLine(t *testing.T) {
	line := join1280("DB_", "PASSWORD") + "=" + pw1280 + " " + strings.Repeat("x ", 1<<15)
	got := scan1280(t, script1280(line), "deploy.sh")
	if len(got) == 0 || got[0].text != pw1280 || got[0].conf < 90 {
		t.Errorf("findings %+v, want the value HIGH", got)
	}
}
