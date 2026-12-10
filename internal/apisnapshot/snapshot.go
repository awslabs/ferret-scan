// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package apisnapshot

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Exception lets one recorded line be missing from the API. It is how a deliberate break within a
// major version is recorded (#211 removed a check name on purpose), and it must say why.
type Exception struct {
	Line   string
	Reason string
}

// Comparison is a snapshot compared with the lines the code produces.
type Comparison struct {
	// Removed are recorded lines the code no longer produces, with no exception: each is a removed
	// or changed feature, which breaks a caller.
	Removed []string
	// Excepted are recorded lines the code no longer produces that an exception allows.
	Excepted []Exception
	// Added are lines the code produces that the snapshot does not record yet.
	Added []string
	// Stale are exceptions that allow nothing: their line is still produced, or is not recorded.
	Stale []Exception
}

// Compare compares a snapshot with the lines the code produces now.
func Compare(recorded, produced []string, exceptions []Exception) Comparison {
	rec := setOf(recorded...)
	prod := setOf(produced...)
	exc := make(map[string]Exception, len(exceptions))
	for _, e := range exceptions {
		exc[e.Line] = e
	}
	var c Comparison
	for _, line := range sortedUnique(recorded) {
		if prod[line] {
			continue
		}
		if e, ok := exc[line]; ok {
			c.Excepted = append(c.Excepted, e)
		} else {
			c.Removed = append(c.Removed, line)
		}
	}
	for _, line := range sortedUnique(produced) {
		if !rec[line] {
			c.Added = append(c.Added, line)
		}
	}
	for _, e := range exceptions {
		if prod[e.Line] || !rec[e.Line] {
			c.Stale = append(c.Stale, e)
		}
	}
	return c
}

// Update returns the snapshot with every produced line added, for UPDATE_API=1. It never drops or
// rewrites a recorded line: when the code no longer produces one and no exception allows it, Update
// returns those lines as refused and the snapshot unchanged. An excepted line stays recorded.
func Update(recorded, produced []string, exceptions []Exception) (updated, refused []string) {
	c := Compare(recorded, produced, exceptions)
	if len(c.Removed) > 0 {
		return sortedUnique(recorded), c.Removed
	}
	return sortedUnique(append(slices.Clip(recorded), produced...)), nil
}

func sortedUnique(lines []string) []string {
	out := slices.Clone(lines)
	slices.Sort(out)
	return slices.Compact(out)
}

// ParseSnapshot reads an api.txt file. It returns the lines and every way the file differs from
// what the generator writes (one sorted line per feature, each once, each in the package): such a
// file was edited by hand, and a reviewer should see that rather than a quiet repair.
func ParseSnapshot(data []byte, importPath string) (lines []string, problems []string) {
	prefix := "pkg " + importPath + ", "
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if text == "" {
		return nil, nil
	}
	if !strings.HasSuffix(text, "\n") {
		problems = append(problems, "the last line has no newline")
	}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		switch {
		case line == "":
			problems = append(problems, fmt.Sprintf("line %d is blank", i+1))
			continue
		case !strings.HasPrefix(line, prefix):
			problems = append(problems, fmt.Sprintf("line %d does not start with %q: %s", i+1, prefix, line))
		case len(lines) > 0 && line == lines[len(lines)-1]:
			problems = append(problems, fmt.Sprintf("line %d repeats line %d: %s", i+1, i, line))
		case len(lines) > 0 && line < lines[len(lines)-1]:
			problems = append(problems, fmt.Sprintf("line %d is out of order: %s", i+1, line))
		}
		lines = append(lines, line)
	}
	return lines, problems
}

// FormatSnapshot renders lines as an api.txt file.
func FormatSnapshot(lines []string) []byte {
	var b strings.Builder
	for _, line := range sortedUnique(lines) {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// issueRef is what an exception's reason must name: the issue or pull request that decided the break.
var issueRef = regexp.MustCompile(`#[0-9]+`)

// ParseExceptions reads an api_exceptions.txt file. Each exception is a "line:" entry holding the
// recorded line exactly, followed by a "reason:" entry that names an issue or pull request (#NNN).
// Blank lines and lines starting with # are comments.
func ParseExceptions(data []byte) ([]Exception, error) {
	var out []Exception
	var problems []string
	seen := map[string]bool{}
	pending := -1 // index in out of an exception still waiting for its reason
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	for i, raw := range strings.Split(text, "\n") {
		n := i + 1
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "line:"):
			if pending >= 0 {
				problems = append(problems, fmt.Sprintf("line %d: the exception above has no reason", n))
			}
			api := strings.TrimSpace(strings.TrimPrefix(line, "line:"))
			if api == "" {
				problems = append(problems, fmt.Sprintf("line %d: empty line:", n))
			}
			if seen[api] {
				problems = append(problems, fmt.Sprintf("line %d: a second exception for %s", n, api))
			}
			seen[api] = true
			out = append(out, Exception{Line: api})
			pending = len(out) - 1
		case strings.HasPrefix(line, "reason:"):
			reason := strings.TrimSpace(strings.TrimPrefix(line, "reason:"))
			switch {
			case pending < 0:
				problems = append(problems, fmt.Sprintf("line %d: a reason with no line: above it", n))
			case !issueRef.MatchString(reason):
				problems = append(problems, fmt.Sprintf("line %d: the reason must name the issue or pull request that decided the break (#NNN): %q", n, reason))
			default:
				out[pending].Reason = reason
			}
			pending = -1
		default:
			problems = append(problems, fmt.Sprintf("line %d: expected a line:, a reason: or a # comment: %q", n, line))
		}
	}
	if pending >= 0 {
		problems = append(problems, fmt.Sprintf("the exception for %s has no reason", out[pending].Line))
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("apisnapshot: exceptions file:\n  %s", strings.Join(problems, "\n  "))
	}
	return out, nil
}
