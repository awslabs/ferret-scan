package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// #1185: after --generate-suppressions the second stderr line names the rule file that was written,
// in --file and --stdin mode, whichever of the flag, suppressions.file or the default chose it.
// The first line ("Updated suppression rules: ...") is quoted by docs and scripts and stays as is.

const generateNamesFileCard = "Billing record uses the sandbox credit card number 4539 0000 0012 3457 for the refund.\n"

const generateFirstLinePrefix = "Updated suppression rules: added 1 (disabled by default), refreshed 0, re-anchored 0, migrated 0 to the current hash formula\n"

// generateNamesFileEnv is a child environment whose config directory and home are inside dir, so the
// default rule file resolves there and never in the user's own ~/.ferret-scan.
func generateNamesFileEnv(dir string) (env []string, cfgDir string) {
	cfgDir = filepath.Join(dir, "cfg")
	home := filepath.Join(dir, "home")
	_ = os.MkdirAll(cfgDir, 0o750)
	_ = os.MkdirAll(home, 0o750)
	env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"USERPROFILE=" + home,
		"FERRET_CONFIG_DIR=" + cfgDir,
	}
	if v := os.Getenv("SystemRoot"); v != "" {
		env = append(env, "SystemRoot="+v)
	}
	return env, cfgDir
}

func TestGenerateSuppressionsNamesTheFileItWrote(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	env, cfgDir := generateNamesFileEnv(dir)
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "document.txt"), []byte(generateNamesFileCard), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(dir, "named-config.yaml") // not in work: a ferret.yaml there would be a project config
	defaultPath := filepath.Join(cfgDir, "suppressions.yaml")
	flagPath := filepath.Join(dir, "by-flag.yaml")
	relPath := filepath.Join(work, "relative.yaml") // --suppression-file relative.yaml: the CLI runs in work
	cfgFilePath := filepath.Join(dir, "by-config.yaml")
	// The config names its file with forward slashes. The path is printed as it was given, so on Windows
	// the second line shows those slashes and not the backslashes of filepath.Join.
	cfgFileShown := filepath.ToSlash(cfgFilePath)
	if err := os.WriteFile(cfgFile,
		[]byte("suppressions:\n  file: '"+cfgFileShown+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		stdin string
		args  []string
		shown string // the path as the second line prints it: as it was given, or the default as it resolved
		file  string // the rule file that must hold the rule afterwards
	}{
		{"file, default path", "", []string{"--file", "document.txt"}, defaultPath, defaultPath},
		{"file, flag", "", []string{"--file", "document.txt", "--suppression-file", flagPath}, flagPath, flagPath},
		{"file, relative flag", "", []string{"--file", "document.txt", "--suppression-file", "relative.yaml"}, "relative.yaml", relPath},
		{"file, suppressions.file", "", []string{"--file", "document.txt", "--config", cfgFile}, cfgFileShown, cfgFilePath},
		{"stdin, default path", generateNamesFileCard, []string{"--stdin", "--stdin-name", "document.txt"}, defaultPath, defaultPath},
		{"stdin, flag", generateNamesFileCard, []string{"--stdin", "--stdin-name", "document.txt", "--suppression-file", flagPath}, flagPath, flagPath},
		{"stdin, relative flag", generateNamesFileCard, []string{"--stdin", "--stdin-name", "document.txt", "--suppression-file", "relative.yaml"}, "relative.yaml", relPath},
		{"stdin, suppressions.file", generateNamesFileCard, []string{"--stdin", "--stdin-name", "document.txt", "--config", cfgFile}, cfgFileShown, cfgFilePath},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Each case starts from no rule file, so every run adds exactly one rule.
			for _, p := range []string{defaultPath, flagPath, relPath, cfgFilePath} {
				_ = os.Remove(p)
			}
			args := append([]string{"--generate-suppressions"}, c.args...)
			r := runCLI(t, bin, work, env, c.stdin, args...)
			wantSecond := "Edit " + c.shown + " to enable specific rules by setting 'enabled: true'\n"
			if !strings.Contains(r.stderr, generateFirstLinePrefix+wantSecond) {
				t.Errorf("stderr lacks the unchanged first line followed by the named second line\nwant: %q%q\ngot:  %q",
					generateFirstLinePrefix, wantSecond, r.stderr)
			}
			if b, err := os.ReadFile(c.file); err != nil || !strings.Contains(string(b), "hash:") { // #nosec G304 -- test temp dir
				t.Errorf("the named file %s holds no rule (err %v)", c.file, err)
			}
		})
	}
}

// A path with a terminal control byte is printed sanitized, so it cannot rewrite the line.
func TestGenerateSuppressionsNamedPathIsSanitized(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows file name cannot hold an escape byte")
	}
	bin := buildScanner(t)
	dir := t.TempDir()
	env, _ := generateNamesFileEnv(dir)
	if err := os.WriteFile(filepath.Join(dir, "document.txt"), []byte(generateNamesFileCard), 0o600); err != nil {
		t.Fatal(err)
	}
	odd := filepath.Join(dir, "odd\x1b[31m.yaml")
	r := runCLI(t, bin, dir, env, "", "--generate-suppressions", "--file", "document.txt", "--suppression-file", odd)
	if strings.Contains(r.stderr, "\x1b") {
		t.Errorf("stderr carries a raw escape byte: %q", r.stderr)
	}
	if !strings.Contains(r.stderr, "\nEdit "+dir) {
		t.Errorf("the second line does not start with the named path: %q", r.stderr)
	}
}

// Under --stdin --enable-redaction without --output, stderr is the findings document, so the
// generation notes (including the named file) stay withheld.
func TestGenerateSuppressionsNotesWithheldWhenStderrCarriesFindings(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	env, _ := generateNamesFileEnv(dir)
	rules := filepath.Join(dir, "rules.yaml")
	r := runCLI(t, bin, dir, env, generateNamesFileCard, "--stdin", "--stdin-name", "document.txt",
		"--generate-suppressions", "--enable-redaction", "--suppression-file", rules)
	if strings.Contains(r.stderr, "Edit ") || strings.Contains(r.stderr, "Updated suppression rules") {
		t.Errorf("generation notes leaked into the findings document on stderr: %q", r.stderr)
	}
	if b, err := os.ReadFile(rules); err != nil || !strings.Contains(string(b), "hash:") { // #nosec G304 -- test temp dir
		t.Errorf("no rule was written to %s (err %v)", rules, err)
	}
}
