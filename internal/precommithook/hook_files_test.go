// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package precommithook

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/awslabs/ferret-scan/v2/internal/preprocessors"
)

// The published hook and the documents' hook examples must hand every staged text file to the
// scanner, whatever its name (#1256). The hook used to carry a list of 31 extensions, so a `.env`,
// a key file with no extension, a `.tfvars` or a `.csv` never reached the scanner, and the hook
// still reported Passed.
//
// The test reads the hook definition and the documents; it holds no copy of a pattern. It applies
// pre-commit's own selection rules (files, exclude, types, types_or, exclude_types) to a list of
// staged files given with the tags pre-commit's identify library gives them.

func tags(t ...string) []string { return t }

// textFiles are staged files the router reads as text, with the tags identify 2.6.20 (the version
// pre-commit 4.7.0 installs) gives them for a one-line ASCII file of that name (UTF-16 for
// utf16.env). The first 28 are the names of issue #1256. To regenerate a row:
//
//	python -c 'import sys; from identify import identify; print(sorted(identify.tags_from_path(sys.argv[1])))' <file>
var textFiles = []struct {
	path string
	tags []string
}{
	{"src/app.py", tags("file", "non-executable", "python", "text")},
	{"config/settings.yaml", tags("file", "non-executable", "text", "yaml")},
	{"notes.txt", tags("file", "non-executable", "plain-text", "text")},
	{"README.md", tags("file", "markdown", "non-executable", "plain-text", "text")},
	{".env", tags("file", "non-executable", "text")},
	{".env.production", tags("file", "non-executable", "text")},
	{"config/app.ini", tags("file", "ini", "non-executable", "text")},
	{"config/app.conf", tags("file", "non-executable", "text")},
	{"config/app.toml", tags("file", "non-executable", "text", "toml")},
	{"src/main/resources/application.properties", tags("file", "java-properties", "non-executable", "text")},
	{"infra/prod.tfvars", tags("file", "non-executable", "terraform", "text")},
	{"infra/main.tf", tags("file", "non-executable", "terraform", "text")},
	{"deploy/id_rsa", tags("file", "non-executable", "text")},
	{"deploy/server.pem", tags("file", "non-executable", "pem", "text")},
	{"deploy/server.key", tags("file", "non-executable", "pem", "text")},
	{".npmrc", tags("file", "non-executable", "text")},
	{"Dockerfile", tags("dockerfile", "file", "non-executable", "text")},
	{"Makefile", tags("file", "makefile", "non-executable", "text")},
	{"export/customers.csv", tags("csv", "file", "non-executable", "text")},
	{"logs/app.log", tags("file", "non-executable", "text")},
	{"web/index.html", tags("file", "html", "non-executable", "text")},
	{"scripts/setup.ps1", tags("file", "non-executable", "powershell", "text")},
	{"scripts/run.bat", tags("batch", "file", "non-executable", "text")},
	{"build.gradle", tags("file", "groovy", "non-executable", "text")},
	{"notebooks/analysis.ipynb", tags("file", "json", "jupyter", "non-executable", "text")},
	{"lib/util.lua", tags("file", "lua", "non-executable", "text")},
	{"app/src/main.dart", tags("dart", "file", "non-executable", "text")},
	{"web/App.vue", tags("file", "non-executable", "text", "vue")},
	{"secrets", tags("file", "non-executable", "text")},
	{"config/credentials", tags("file", "non-executable", "text")},
	{"scripts/deploy", tags("file", "non-executable", "text")},
	{"notes.txt.bak", tags("file", "non-executable", "text")},
	{"data/export.weird-ext-xyz", tags("file", "non-executable", "text")},
	{"my notes.txt", tags("file", "non-executable", "plain-text", "text")},
	{"config/.env.local", tags("file", "non-executable", "text")},
	{"utf16.env", tags("dotenv", "file", "non-executable", "text")},
	{"deploy/id_ed25519", tags("file", "non-executable", "text")},
	{"-leading-dash.env", tags("dotenv", "file", "non-executable", "text")},
	{"docs/letter.rtf", tags("file", "non-executable", "text")},
	{"img/icon.svg", tags("file", "image", "non-executable", "svg", "text", "xml")},
	{"other/go.sum", tags("file", "go-sum", "non-executable", "text")},
	{"other/package-lock.json", tags("file", "json", "non-executable", "text")},
}

// documentTags are the tags identify gives a file of each kind the router reads BY EXTENSION
// (Office and OpenDocument, PDF, pictures, audio, video), for 64 random bytes under that name.
//
// Every extension the router reads by extension must have a row here: a kind added to the router
// is a decision for the hook as well, and this is where the test asks for it. In this step the
// hook hands none of them (see handedInThisStep).
var documentTags = map[string][]string{
	".jpg":  tags("binary", "file", "image", "jpeg", "non-executable"),
	".jpeg": tags("binary", "file", "image", "jpeg", "non-executable"),
	".tiff": tags("binary", "file", "image", "non-executable", "tiff"),
	".tif":  tags("binary", "file", "image", "non-executable", "tiff"),
	".png":  tags("binary", "file", "image", "non-executable", "png"),
	".gif":  tags("binary", "file", "gif", "image", "non-executable"),
	".bmp":  tags("binary", "bitmap", "file", "image", "non-executable"),
	".webp": tags("binary", "file", "image", "non-executable", "webp"),
	".heic": tags("binary", "file", "non-executable"),
	".heif": tags("binary", "file", "non-executable"),
	".avif": tags("avif", "binary", "file", "image", "non-executable"),
	".pdf":  tags("binary", "file", "non-executable", "pdf"),
	".docx": tags("binary", "file", "non-executable"),
	".xlsx": tags("binary", "file", "non-executable"),
	".pptx": tags("binary", "file", "non-executable"),
	".docm": tags("binary", "file", "non-executable"),
	".xlsm": tags("binary", "file", "non-executable"),
	".pptm": tags("binary", "file", "non-executable"),
	".odt":  tags("binary", "file", "non-executable"),
	".ods":  tags("binary", "file", "non-executable"),
	".odp":  tags("binary", "file", "non-executable"),
	".ott":  tags("binary", "file", "non-executable"),
	".ots":  tags("binary", "file", "non-executable"),
	".otp":  tags("binary", "file", "non-executable"),
	".doc":  tags("binary", "file", "non-executable"),
	".xls":  tags("binary", "file", "non-executable"),
	".ppt":  tags("binary", "file", "non-executable"),
	".mp3":  tags("binary", "file", "non-executable"),
	".flac": tags("binary", "file", "non-executable"),
	".wav":  tags("audio", "binary", "file", "non-executable", "wav"),
	".m4a":  tags("binary", "file", "non-executable"),
	".mp4":  tags("binary", "file", "non-executable"),
	".m4v":  tags("binary", "file", "non-executable"),
	".mov":  tags("binary", "file", "non-executable"),
	".3gp":  tags("binary", "file", "non-executable"),
	".3g2":  tags("binary", "file", "non-executable"),
}

// handedInThisStep says which kinds the published hook hands over in this step: every text file,
// and no document, picture, audio or video file. The time the scanner needs to read a PDF at
// commit time is not bounded yet, so PDFs follow in a second step; Office and OpenDocument files
// can carry other documents inside them and follow in the same step, with pictures, audio and
// video. That step changes this function and the hook together.
func handedInThisStep(isDocument bool) bool { return !isDocument }

// selection is what pre-commit reads to choose the staged files a hook is handed.
type selection struct {
	files, exclude              string
	types, typesOr, excludeTyps []string
}

// hook is one hook as pre-commit would run it.
type hook struct {
	where         string // file and line, for messages
	id            string
	sel           selection
	argv          []string // entry, then args; pre-commit appends the file names after these
	passFilenames bool
}

var reCache = map[string]*regexp.Regexp{}

func compile(t *testing.T, where, pattern string) *regexp.Regexp {
	t.Helper()
	if re, ok := reCache[pattern]; ok {
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("%s: pattern %q does not compile: %v", where, pattern, err)
	}
	reCache[pattern] = re
	return re
}

// hands applies pre-commit's selection: `files` and `exclude` are searched in the path (Python's
// re.search, which RE2 matches for these patterns), every tag in `types` must be present, at least
// one of `types_or` when it is set, and none of `exclude_types`. withExclude false leaves the
// `exclude` pattern out, for examples whose `exclude` is a choice of paths of their own.
func (h hook) hands(t *testing.T, path string, tagset []string, withExclude bool) bool {
	t.Helper()
	has := map[string]bool{}
	for _, x := range tagset {
		has[x] = true
	}
	if h.sel.files != "" && !compile(t, h.where, h.sel.files).MatchString(path) {
		return false
	}
	if withExclude && compile(t, h.where, h.sel.exclude).MatchString(path) {
		return false
	}
	for _, x := range h.sel.types {
		if !has[x] {
			return false
		}
	}
	if len(h.sel.typesOr) > 0 {
		one := false
		for _, x := range h.sel.typesOr {
			one = one || has[x]
		}
		if !one {
			return false
		}
	}
	for _, x := range h.sel.excludeTyps {
		if has[x] {
			return false
		}
	}
	return true
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test's directory")
		}
		dir = parent
	}
}

func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// shellSplit splits an `entry` the way pre-commit does (shlex.split): on blanks, honouring single
// and double quotes.
func shellSplit(s string) []string {
	var out []string
	var cur strings.Builder
	in, quote, started := false, rune(0), false
	for _, r := range s {
		switch {
		case in && r == quote:
			in = false
		case in:
			cur.WriteRune(r)
		case r == '\'' || r == '"':
			in, quote, started = true, r, true
		case r == ' ' || r == '\t':
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}

// fromMap builds a hook from its YAML mapping on top of base: keys the mapping sets replace the
// base's, as a key in .pre-commit-config.yaml replaces the one in .pre-commit-hooks.yaml.
func fromMap(base hook, m map[string]any, where string) hook {
	h := base
	h.where = where
	if v, ok := m["id"]; ok {
		h.id = fmt.Sprint(v)
	}
	if v, ok := m["files"]; ok {
		h.sel.files = fmt.Sprint(v)
	}
	if v, ok := m["exclude"]; ok {
		h.sel.exclude = fmt.Sprint(v)
	}
	if v, ok := m["types"]; ok {
		h.sel.types = strs(v)
	}
	if v, ok := m["types_or"]; ok {
		h.sel.typesOr = strs(v)
	}
	if v, ok := m["exclude_types"]; ok {
		h.sel.excludeTyps = strs(v)
	}
	entry, args := base.argv, []string(nil)
	if len(base.argv) > 0 {
		entry, args = base.argv[:1], base.argv[1:]
	}
	if v, ok := m["entry"]; ok {
		entry = shellSplit(fmt.Sprint(v))
	}
	if v, ok := m["args"]; ok {
		args = strs(v)
	}
	h.argv = append(append([]string{}, entry...), args...)
	if v, ok := m["pass_filenames"]; ok {
		h.passFilenames = v == true
	}
	return h
}

// defaults is a hook with pre-commit's defaults for every selection key, the base of a
// `repo: local` hook.
func defaults() hook {
	return hook{sel: selection{exclude: "^$", types: []string{"file"}}, passFilenames: true}
}

func published(t *testing.T, root string) hook {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, ".pre-commit-hooks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := yaml.Unmarshal(data, &list); err != nil {
		t.Fatalf(".pre-commit-hooks.yaml: %v", err)
	}
	for _, m := range list {
		if m["id"] == "ferret-scan" {
			return fromMap(defaults(), m, ".pre-commit-hooks.yaml")
		}
	}
	t.Fatal(".pre-commit-hooks.yaml defines no hook with id ferret-scan")
	return hook{}
}

// routerDocumentExtensions are the extensions the router reads by extension, from the validator
// the router itself consults (isBinaryDocument in internal/router).
func routerDocumentExtensions() []string {
	v := preprocessors.NewFileExtensionValidator()
	var out []string
	for _, list := range [][]string{v.GetOfficeExtensions(), v.GetPDFExtensions(), v.GetImageExtensions(),
		v.GetAudioExtensions(), v.GetVideoExtensions()} {
		out = append(out, list...)
	}
	sort.Strings(out)
	return out
}

// candidates are every staged file of the test, with whether the hook should be handed it.
type candidateFile struct {
	path       string
	tags       []string
	isDocument bool
}

func candidates(t *testing.T) []candidateFile {
	t.Helper()
	var out []candidateFile
	for _, f := range textFiles {
		out = append(out, candidateFile{f.path, f.tags, false})
	}
	for _, ext := range routerDocumentExtensions() {
		tg, ok := documentTags[ext]
		if !ok {
			t.Errorf("the router reads %s files by extension, and this test has no pre-commit tags for the kind: "+
				"record them in documentTags (identify.tags_from_path of a file of that kind) and decide in "+
				"handedInThisStep whether the published hook hands it", ext)
			continue
		}
		out = append(out, candidateFile{"docs/sample" + ext, tg, true})
	}
	// The router reads vector graphics with a reader of their own; they are text to pre-commit.
	for _, ext := range preprocessors.NewFileExtensionValidator().GetVectorExtensions() {
		found := false
		for _, f := range textFiles {
			found = found || strings.HasSuffix(f.path, ext)
		}
		if !found {
			t.Errorf("the router reads %s files with a reader of their own and textFiles has no %s file: add one", ext, ext)
		}
	}
	return out
}

func TestPublishedHookIsHandedEveryTextFileAndNoDocumentYet(t *testing.T) {
	root := repoRoot(t)
	h := published(t, root)
	var notHanded, handedEarly []string
	for _, c := range candidates(t) {
		got := h.hands(t, c.path, c.tags, true)
		want := handedInThisStep(c.isDocument)
		switch {
		case want && !got:
			notHanded = append(notHanded, c.path)
		case !want && got:
			handedEarly = append(handedEarly, c.path)
		}
	}
	if len(notHanded) > 0 {
		t.Errorf("the published hook is not handed %d staged text file(s) the scanner reads, so a secret in them "+
			"passes the hook unseen: %s", len(notHanded), strings.Join(notHanded, ", "))
	}
	if len(handedEarly) > 0 {
		t.Errorf("the published hook is handed %d document file(s) in this step (handedInThisStep says not yet): %s",
			len(handedEarly), strings.Join(handedEarly, ", "))
	}
}

// A staged file whose name starts with a dash was read as an unknown option: the scanner exits 2
// and the commit is blocked. `--` as the last argument makes every name after it a file name.
func TestPublishedHookEndsItsOptionsBeforeTheFileNames(t *testing.T) {
	h := published(t, repoRoot(t))
	if !h.passFilenames {
		t.Fatal("the published hook does not pass file names")
	}
	if n := len(h.argv); n == 0 || h.argv[n-1] != "--" {
		t.Errorf("the published hook's arguments %q do not end with \"--\": a staged file named like an option "+
			"(-notes.txt) exits 2 and blocks the commit", h.argv)
	}
}

type fencedBlock struct {
	line int
	body string
}

var (
	fence   = regexp.MustCompile("^\\s*```")
	heredoc = regexp.MustCompile(`<<-?\s*['"]?(\w+)['"]?\s*$`)
)

// yamlTexts returns the text of every fenced code block of a document, and the body of every
// here-document inside one (a block that writes .pre-commit-config.yaml with cat << 'EOF').
func yamlTexts(doc string) []fencedBlock {
	lines := strings.Split(doc, "\n")
	var out []fencedBlock
	for i := 0; i < len(lines); i++ {
		if !fence.MatchString(lines[i]) {
			continue
		}
		start := i + 1
		j := start
		for j < len(lines) && !fence.MatchString(lines[j]) {
			j++
		}
		body := lines[start:j]
		out = append(out, fencedBlock{start + 1, strings.Join(body, "\n")})
		for k := 0; k < len(body); k++ {
			m := heredoc.FindStringSubmatch(body[k])
			if m == nil {
				continue
			}
			end := k + 1
			for end < len(body) && strings.TrimSpace(body[end]) != m[1] {
				end++
			}
			out = append(out, fencedBlock{start + k + 2, strings.Join(body[k+1:end], "\n")})
			k = end
		}
		i = j
	}
	return out
}

// exampleHooks returns the ferret-scan hooks a parsed block defines, and whether the block is a
// fragment that sets a top-level `files` pattern of its own.
func exampleHooks(pub hook, v any, where string) (hooks []hook, filesFragment bool) {
	isOurs := func(m map[string]any) bool { return strings.HasPrefix(fmt.Sprint(m["id"]), "ferret-scan") }
	switch x := v.(type) {
	case map[string]any:
		if repos, ok := x["repos"].([]any); ok {
			for _, r := range repos {
				rm, _ := r.(map[string]any)
				remote := strings.Contains(fmt.Sprint(rm["repo"]), "awslabs/ferret-scan")
				hs, _ := rm["hooks"].([]any)
				for _, hv := range hs {
					hm, _ := hv.(map[string]any)
					if hm == nil || !isOurs(hm) {
						continue
					}
					base := defaults()
					if remote {
						base = pub
					}
					hooks = append(hooks, fromMap(base, hm, where))
				}
			}
			return hooks, false
		}
		if isOurs(x) {
			return []hook{fromMap(pub, x, where)}, false
		}
		_, filesFragment = x["files"]
		return nil, filesFragment
	case []any:
		for _, item := range x {
			if m, _ := item.(map[string]any); m != nil && isOurs(m) {
				hooks = append(hooks, fromMap(pub, m, where))
			}
		}
	}
	return hooks, false
}

// The examples in the documents are what users copy. Each configuration's ferret-scan hooks,
// taken together, must be handed the same kinds of file as the published hook, and each hook's
// arguments must end with `--`. An example's `exclude` is left out of the comparison: it is a
// choice of paths (test files, docs/) that the example makes on purpose, not a choice of kinds.
func TestDocumentedHookExamplesAreHandedWhatThePublishedHookIs(t *testing.T) {
	root := repoRoot(t)
	pub := published(t, root)
	cands := candidates(t)
	want := map[string]bool{}
	for _, c := range cands {
		want[c.path] = pub.hands(t, c.path, c.tags, false)
	}
	checked := 0
	for _, doc := range []string{"docs/PRE_COMMIT_INTEGRATION.md", "docs/INSTALLATION.md", "docs/DOCKER_INTEGRATION.md"} {
		data, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range yamlTexts(string(data)) {
			var v any
			if yaml.Unmarshal([]byte(b.body), &v) != nil {
				continue // shell commands, JSON output and other blocks that are not YAML
			}
			where := fmt.Sprintf("%s:%d", doc, b.line)
			hooks, fragment := exampleHooks(pub, v, where)
			if fragment {
				t.Errorf("%s: a fragment sets a `files` pattern; a list of names leaves out the files a secret "+
					"is committed in by mistake. Use `exclude` for paths and keep `types: [text]`", where)
			}
			if len(hooks) == 0 {
				continue
			}
			checked += len(hooks)
			var missing, extra []string
			for _, c := range cands {
				got := false
				for _, h := range hooks {
					got = got || h.hands(t, c.path, c.tags, false)
				}
				if want[c.path] && !got {
					missing = append(missing, c.path)
				}
				if !want[c.path] && got {
					extra = append(extra, c.path)
				}
			}
			if len(missing) > 0 {
				t.Errorf("%s: the example's hooks are not handed %d file(s) the published hook is: %s",
					where, len(missing), strings.Join(missing, ", "))
			}
			if len(extra) > 0 {
				t.Errorf("%s: the example's hooks are handed %d file(s) the published hook is not: %s",
					where, len(extra), strings.Join(extra, ", "))
			}
			for _, h := range hooks {
				if n := len(h.argv); h.passFilenames && (n == 0 || h.argv[n-1] != "--") {
					t.Errorf("%s: hook %s: the arguments %q do not end with \"--\"", where, h.id, h.argv)
				}
			}
		}
	}
	// The documents hold about two dozen hook examples; finding far fewer means the parsing above
	// stopped seeing them, and the test would pass on nothing.
	t.Logf("checked %d ferret-scan hook examples in the documents", checked)
	if checked < 20 {
		t.Errorf("found %d ferret-scan hook examples in the documents, expected at least 20", checked)
	}
}
