// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/config"
	"github.com/awslabs/ferret-scan/v2/internal/core"
	"github.com/awslabs/ferret-scan/v2/internal/help"
)

// #1123: `ferret-scan --help` is hand-written prose, and nothing tied it to the flags the binary
// registers. It omitted --bind and --show-suppressed, and three facts in it were wrong. These tests
// close that in both directions, through the built binary, because the shipped program's output is
// the thing a user reads.
//
// The oracle is `-h`: Go's flag.PrintDefaults lists every registered flag, and the registrations all
// live inside main(), where flag.VisitAll in a test sees none of them. The `-h` set is cross-checked
// against realFlags (the source scan) so a regex that stops matching cannot make this vacuous.

// hiddenFromHelp lists registered flags deliberately absent from --help, with the reason. It is
// empty and must stay accountable: TestHiddenFromHelpEntriesAreStillHidden fails on a stale entry.
var hiddenFromHelp = map[string]string{}

var (
	dashHRow      = regexp.MustCompile(`(?m)^  -([a-zA-Z0-9][a-zA-Z0-9-]*)`)
	helpOptionRow = regexp.MustCompile(`^  --([a-z0-9][a-z0-9-]*)(?:, -([a-zA-Z]))?(?:\s|$)`)
)

// registeredFromDashH returns the flag names `-h` prints (stderr output of flag.PrintDefaults).
func registeredFromDashH(dashH string) map[string]bool {
	out := map[string]bool{}
	for _, m := range dashHRow.FindAllStringSubmatch(dashH, -1) {
		out[m[1]] = true
	}
	return out
}

// namesInHelpOptions returns the flag names with a row in the OPTIONS section of --help: from the
// `OPTIONS:` header to the next column-0 header, only lines of exactly two spaces then `--name`,
// plus a same-row `, -x` alias. Indented `Note:` lines and EXAMPLES are never rows.
func namesInHelpOptions(helpText string) map[string]bool {
	out := map[string]bool{}
	in := false
	for _, line := range strings.Split(helpText, "\n") {
		if strings.HasPrefix(line, "OPTIONS:") {
			in = true
			continue
		}
		if in && line != "" && line[0] != ' ' && line[0] != '\t' {
			break
		}
		if !in {
			continue
		}
		if m := helpOptionRow.FindStringSubmatch(line); m != nil {
			out[m[1]] = true
			if m[2] != "" {
				out[m[2]] = true
			}
		}
	}
	return out
}

// helpDrift compares the registered set with the help rows and returns one message per defect.
func helpDrift(registered, inHelp map[string]bool, hidden map[string]string) []string {
	var msgs []string
	for name := range registered {
		if !inHelp[name] {
			if _, ok := hidden[name]; !ok {
				msgs = append(msgs, "registered flag -"+name+" has no row in --help OPTIONS")
			}
		}
	}
	for name := range inHelp {
		if !registered[name] {
			msgs = append(msgs, "--help OPTIONS has a row for -"+name+", which is not a registered flag")
		}
	}
	sort.Strings(msgs)
	return msgs
}

func runHelp(t *testing.T, bin string, env []string, args ...string) (stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(bin, args...) // #nosec G204 -- bin is built by the test
	cmd.Env = append(os.Environ(), env...)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	_ = cmd.Run() // -h exits 0 or 2 depending on the flag package; the text is what is checked
	return so.String(), se.String()
}

func helpIsolatedEnv(t *testing.T) []string {
	t.Helper()
	d := t.TempDir()
	return []string{"HOME=" + d, "FERRET_CONFIG_DIR=" + d, "XDG_CONFIG_HOME=" + d, "NO_COLOR=1", "APPDATA=" + d, "USERPROFILE=" + d}
}

// helpSurfaces builds the binary once and captures `--help` and `-h`.
func helpSurfaces(t *testing.T) (bin, helpText, dashH string, env []string) {
	t.Helper()
	bin = buildScanner(t)
	env = helpIsolatedEnv(t)
	helpText, _ = runHelp(t, bin, env, "--help", "--no-color")
	_, dashH = runHelp(t, bin, env, "-h")
	return
}

// TestEveryRegisteredFlagIsInHelp is the guard: registered minus help minus hiddenFromHelp is empty,
// and help minus registered is empty. The `-h` oracle must itself equal the registrations in source.
func TestEveryRegisteredFlagIsInHelp(t *testing.T) {
	_, helpText, dashH, _ := helpSurfaces(t)
	registered := registeredFromDashH(dashH)
	inHelp := namesInHelpOptions(helpText)

	// Non-vacuity: a regex that stops matching must not pass the two-way check.
	for _, must := range []string{"file", "checks", "format", "p"} {
		if !registered[must] || !inHelp[must] {
			t.Fatalf("the extractors do not see %q (-h: %v, --help: %v); every assertion below would be vacuous",
				must, registered[must], inHelp[must])
		}
	}
	if len(registered) < 35 || len(inHelp) < 35 {
		t.Fatalf("only %d registered and %d help names found; expected at least 35 of each", len(registered), len(inHelp))
	}

	// The oracle agrees with the registrations in source.
	src := realFlags(t)
	for name := range src {
		if !registered[name] {
			t.Errorf("flag %q is registered in source but `-h` does not list it", name)
		}
	}
	for name := range registered {
		if !src[name] {
			t.Errorf("`-h` lists -%s but no registration was found in cmd/*.go", name)
		}
	}

	for _, m := range helpDrift(registered, inHelp, hiddenFromHelp) {
		t.Error(m)
	}
}

// TestHiddenFromHelpEntriesAreStillHidden keeps hiddenFromHelp honest: an entry must still be a
// registered flag and must still be absent from --help.
func TestHiddenFromHelpEntriesAreStillHidden(t *testing.T) {
	if len(hiddenFromHelp) == 0 {
		return
	}
	_, helpText, dashH, _ := helpSurfaces(t)
	registered := registeredFromDashH(dashH)
	inHelp := namesInHelpOptions(helpText)
	for name, why := range hiddenFromHelp {
		if why == "" {
			t.Errorf("hiddenFromHelp[%q] has no reason", name)
		}
		if !registered[name] {
			t.Errorf("hiddenFromHelp lists -%s, which is no longer registered; delete the entry", name)
		}
		if inHelp[name] {
			t.Errorf("hiddenFromHelp lists -%s, which now has a --help row; delete the entry", name)
		}
	}
}

// TestTheHelpGuardCatchesAPlantedOmission runs the extractors and comparison on synthetic text.
func TestTheHelpGuardCatchesAPlantedOmission(t *testing.T) {
	dashH := "Usage of x:\n  -bind string\n    \tdesc\n  -file string\n    \tdesc\n  -p\n    \talias\n  -preprocess-only\n    \tdesc\n"
	full := "USAGE:\n  x --file f\n\nOPTIONS:\n  --file  <path>  d\n  --preprocess-only, -p  d\n  --bind  <addr>  d\n\t\t\tNote: --bogus is not a row\n\nEXAMPLES:\n  --bogus  not a row either\n"
	reg := registeredFromDashH(dashH)
	if len(reg) != 4 || !reg["bind"] || !reg["p"] {
		t.Fatalf("-h extraction wrong: %v", reg)
	}
	in := namesInHelpOptions(full)
	if !in["p"] || !in["preprocess-only"] || in["bogus"] {
		t.Fatalf("OPTIONS extraction wrong (alias must count, Note lines and EXAMPLES must not): %v", in)
	}
	if got := helpDrift(reg, in, nil); len(got) != 0 {
		t.Fatalf("clean synthetic text reported drift: %v", got)
	}

	omitted := strings.Replace(full, "  --bind  <addr>  d\n", "", 1)
	got := helpDrift(reg, namesInHelpOptions(omitted), nil)
	if len(got) != 1 || !strings.Contains(got[0], "-bind") {
		t.Errorf("a deleted --bind row must be reported, got %v", got)
	}
	extra := strings.Replace(full, "  --bind  <addr>  d\n", "  --bind  <addr>  d\n  --bogus  d\n", 1)
	got = helpDrift(reg, namesInHelpOptions(extra), nil)
	if len(got) != 1 || !strings.Contains(got[0], "-bogus") {
		t.Errorf("an unregistered --bogus row must be reported, got %v", got)
	}
	if got := helpDrift(reg, namesInHelpOptions(omitted), map[string]string{"bind": "test"}); len(got) != 0 {
		t.Errorf("a hiddenFromHelp entry must excuse the omission, got %v", got)
	}
}

// TestHelpRowsNameTheFlagsAddedFor1123 pins the two rows the issue found missing, with the facts the
// issue requires of them.
func TestHelpRowsNameTheFlagsAddedFor1123(t *testing.T) {
	_, helpText, _, _ := helpSurfaces(t)
	for _, want := range []string{"[--bind <addr>]", "--bind 0.0.0.0", "127.0.0.1", "FERRET_CONTAINER_MODE", "no authentication", "[SUPP]", "defaults.show_suppressed"} {
		if !strings.Contains(helpText, want) {
			t.Errorf("--help does not contain %q", want)
		}
	}
}

// TestHelpStatesTheRealSuppressionDefault: the default suppression file is suppressions.yaml in the
// config directory, never ./.ferret-scan-suppressions.yaml.
func TestHelpStatesTheRealSuppressionDefault(t *testing.T) {
	bin := buildScanner(t)
	tmp := t.TempDir()
	env := []string{"HOME=" + tmp, "FERRET_CONFIG_DIR=" + tmp, "XDG_CONFIG_HOME=" + tmp, "NO_COLOR=1"}
	helpText, _ := runHelp(t, bin, env, "--help", "--no-color")
	_, dashH := runHelp(t, bin, env, "-h")

	want := filepath.Join(tmp, "suppressions.yaml")
	if !strings.Contains(helpText, want) {
		t.Errorf("--help does not print the resolved suppression file %q", want)
	}
	for name, text := range map[string]string{"--help": helpText, "-h": dashH} {
		if strings.Contains(text, "default: .ferret-scan-suppressions.yaml") {
			t.Errorf("%s gives .ferret-scan-suppressions.yaml as the default suppression file", name)
		}
		if !strings.Contains(text, "suppressions.yaml") {
			t.Errorf("%s does not name suppressions.yaml", name)
		}
	}
}

// TestCWDSuppressionFileIsNotAutoLoaded pins the behaviour the corrected text describes: with no
// config, enabled rules in ./.ferret-scan-suppressions.yaml suppress nothing.
func TestCWDSuppressionFileIsNotAutoLoaded(t *testing.T) {
	bin := buildScanner(t)
	env := append(helpIsolatedEnv(t), "FERRET_CONFIG_DIR="+t.TempDir())
	work := t.TempDir()
	sample := "card on file 4000000000000002 for testing\ncontact jane.doe@example.org\n"
	if err := os.WriteFile(filepath.Join(work, "sample.txt"), []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := func(args ...string) (int, int) {
		cmd := exec.Command(bin, append([]string{"--file", "sample.txt", "--confidence", "all", "--quiet", "--format", "json", "--no-color"}, args...)...) // #nosec G204 -- test-built binary
		cmd.Dir = work
		cmd.Env = append(os.Environ(), env...)
		out, _ := cmd.Output()
		var d struct {
			Results []json.RawMessage `json:"results"`
			Stats   struct {
				Suppressed int `json:"suppressed"`
			} `json:"stats"`
		}
		if err := json.Unmarshal(out, &d); err != nil {
			t.Fatalf("scan output is not JSON: %v\n%s", err, out)
		}
		return len(d.Results), d.Stats.Suppressed
	}

	gen := filepath.Join(work, "gen.yaml")
	scan("--suppression-file", gen, "--generate-suppressions")
	raw, err := os.ReadFile(gen) // #nosec G304 -- a temp file the test wrote
	if err != nil {
		t.Fatalf("no suppression file generated: %v", err)
	}
	on := strings.ReplaceAll(string(raw), "enabled: false", "enabled: true")
	if err := os.WriteFile(filepath.Join(work, ".ferret-scan-suppressions.yaml"), []byte(on), 0o600); err != nil {
		t.Fatal(err)
	}

	results, suppressed := scan()
	if results == 0 || suppressed != 0 {
		t.Errorf("without --suppression-file the cwd rule file must not load: results=%d suppressed=%d (want >0 and 0)", results, suppressed)
	}
	// Non-vacuity: the same rules, named, do suppress.
	results, suppressed = scan("--suppression-file", ".ferret-scan-suppressions.yaml")
	if suppressed == 0 {
		t.Errorf("the rule file does not suppress even when named (results=%d), so the check above proves nothing", results)
	}
}

// TestFailOnIncompleteHelpNamesEveryCause: every NOT FULLY EXAMINED cause, and the not-redacted
// condition, appears in the --help row and in the -h usage.
func TestFailOnIncompleteHelpNamesEveryCause(t *testing.T) {
	_, helpText, dashH, _ := helpSurfaces(t)
	var causes []string
	for c := unscannedCause(0); c.String() != "unknown"; c++ {
		causes = append(causes, c.String())
	}
	if len(causes) < 8 {
		t.Fatalf("found %d causes, expected 8; the iteration is wrong", len(causes))
	}
	block := func(text, start string) string {
		i := strings.Index(text, start)
		if i < 0 {
			t.Fatalf("no %q in output", start)
		}
		rest := text[i+len(start):]
		if j := regexp.MustCompile(`\n  -`).FindStringIndex(rest); j != nil {
			rest = rest[:j[0]]
		}
		return rest
	}
	for name, text := range map[string]string{
		"--help": block(helpText, "  --fail-on-incomplete"),
		"-h":     block(dashH, "  -fail-on-incomplete"),
	} {
		flat := strings.Join(strings.Fields(text), " ")
		for _, c := range append(append([]string{}, causes...), "cleartext", "stdout") {
			if !strings.Contains(flat, c) {
				t.Errorf("%s --fail-on-incomplete text does not mention %q", name, c)
			}
		}
		if strings.Contains(flat, "only warn on stderr") {
			t.Errorf("%s --fail-on-incomplete text still says the conditions only warn on stderr", name)
		}
	}
}

// TestHelpNamesEveryProjectConfigName pins help.ProjectConfigNames to config.FindConfigFile's
// real order and to the CONFIGURATION text.
func TestHelpNamesEveryProjectConfigName(t *testing.T) {
	_, helpText, _, _ := helpSurfaces(t)
	if !strings.Contains(helpText, strings.Join(help.ProjectConfigNames, ", ")) {
		t.Errorf("--help CONFIGURATION does not list the project config names in order: %v", help.ProjectConfigNames)
	}

	t.Setenv("FERRET_CONFIG_DIR", t.TempDir())
	for i, first := range help.ProjectConfigNames {
		dir := t.TempDir()
		for _, n := range help.ProjectConfigNames[i:] {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("defaults: {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Chdir(dir)
		if got := config.FindConfigFile(); got != first {
			t.Errorf("with %v present FindConfigFile returned %q, want %q; help.ProjectConfigNames is out of step",
				help.ProjectConfigNames[i:], got, first)
		}
	}
	// And FindConfigFile knows no name the list lacks.
	dir := t.TempDir()
	for _, n := range help.ProjectConfigNames {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("defaults: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range help.ProjectConfigNames {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	if got := config.FindConfigFile(); got != "" {
		t.Errorf("FindConfigFile found %q in a directory holding none of help.ProjectConfigNames", got)
	}
}

// TestValidatorCountsMatchTheRegistry: the --help --checks row equals core.CheckNames(), and the
// hard-coded validator counts in README.md and docs/architecture-diagram.md equal len(CheckNames()).
func TestValidatorCountsMatchTheRegistry(t *testing.T) {
	_, helpText, _, _ := helpSurfaces(t)
	want := core.CheckNames()
	var row string
	for _, l := range strings.Split(helpText, "\n") {
		if strings.HasPrefix(l, "  --checks") {
			row = l
			break
		}
	}
	i := strings.Index(row, "Specific checks to run: ")
	if i < 0 {
		t.Fatalf("no --checks row in --help: %q", row)
	}
	list := row[i+len("Specific checks to run: "):]
	list = strings.Fields(list)[0]
	got := strings.Split(list, ",")
	if len(got) < 2 || got[len(got)-1] != "all" {
		t.Fatalf("unexpected --checks list %q", list)
	}
	got = got[:len(got)-1]
	sort.Strings(got)
	w := append([]string{}, want...)
	sort.Strings(w)
	if strings.Join(got, ",") != strings.Join(w, ",") {
		t.Errorf("--help --checks row lists %v, core.CheckNames() is %v", got, w)
	}

	sites := 0
	for _, f := range []string{"README.md", "docs/architecture-diagram.md"} {
		raw, err := os.ReadFile(filepath.Join("..", f)) // #nosec G304 -- fixed repo paths
		if err != nil {
			t.Fatal(err)
		}
		for n, v := range validatorCountClaims(string(raw)) {
			sites++
			if v.count != len(want) {
				t.Errorf("%s:%d says %d validators, core.CheckNames() has %d", f, n, v.count, len(want))
			}
		}
	}
	if sites == 0 {
		t.Errorf("found no validator-count statement in README.md or docs/architecture-diagram.md; the pattern has stopped matching")
	}
}

type countClaim struct{ count int }

var validatorCountWords = map[string]int{"Eighteen": 18, "Nineteen": 19, "Twenty": 20, "Twenty-one": 21, "Twenty-two": 22, "Twenty-three": 23, "Twenty-four": 24}

var validatorCount = regexp.MustCompile(`\b(?:(\d+)|(Eighteen|Nineteen|Twenty(?:-(?:one|two|three|four))?))(?:-| )(?:Context-Enhanced |specialized |specialised )?[Vv]alidators?\b`)

// validatorCountClaims returns the validator count each line states, keyed by 1-indexed line number.
func validatorCountClaims(text string) map[int]countClaim {
	out := map[int]countClaim{}
	for n, line := range strings.Split(text, "\n") {
		for _, m := range validatorCount.FindAllStringSubmatch(line, -1) {
			v := validatorCountWords[m[2]]
			if m[1] != "" {
				v, _ = strconv.Atoi(m[1])
			}
			out[n+1] = countClaim{v}
		}
	}
	return out
}

// TestValidatorCountExtractorSeesAPlantedWrongCount keeps the count guard non-vacuous.
func TestValidatorCountExtractorSeesAPlantedWrongCount(t *testing.T) {
	got := validatorCountClaims("intro\nNineteen validators here\n18 Context-Enhanced Validators\nno claim\n")
	if got[2].count != 19 || got[3].count != 18 || len(got) != 2 {
		t.Errorf("extractor result %v", got)
	}
}
