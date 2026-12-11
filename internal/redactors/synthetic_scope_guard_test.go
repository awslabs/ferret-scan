// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactors

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guards for #886, read off the source of every non-test .go file in the module.
//
// A synthetic replacement is drawn through a scope, so that one value gets one replacement per
// invocation. Three ways to undo that without any test noticing are ruled out here:
//
//  1. calling the unscoped draws (replacement.Synthetic, replacement.SyntheticName) to write a value:
//     each call is an independent draw, which is the bug;
//  2. passing a nil scope where the strategy may be synthetic: that is an error at run time, but a
//     path no test exercises would ship it;
//  3. seeding a scope outside a test: every "synthetic" value would become a function of a constant.

type sourceCall struct {
	file string // module-relative, slash-separated
	pos  token.Position
	call *ast.CallExpr
	name string // the function called
	qual string // the package qualifier, "" for a call from inside the declaring package
}

// of reports whether the call reaches pkg's function: qualified by pkg's name from anywhere, or
// unqualified from a file in pkg's own directory.
func (c sourceCall) of(pkg, dir string) bool {
	if c.qual != "" {
		return c.qual == pkg
	}
	return filepath.ToSlash(filepath.Dir(c.file)) == dir
}

// walkProductionFiles parses every non-test .go file of the module and calls fn with its
// module-relative, slash-separated path.
func walkProductionFiles(t *testing.T, fn func(rel string, fset *token.FileSet, file *ast.File)) {
	t.Helper()
	root := moduleRoot(t)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		rel, _ := filepath.Rel(root, path)
		fn(filepath.ToSlash(rel), fset, file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// productionCalls returns every call of a function whose name is in names, written pkg.Name(...) or
// Name(...), in every non-test .go file of the module.
func productionCalls(t *testing.T, names map[string]bool) []sourceCall {
	t.Helper()
	var out []sourceCall
	walkProductionFiles(t, func(rel string, fset *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			c := sourceCall{file: rel, pos: fset.Position(call.Pos()), call: call}
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				c.name = fn.Sel.Name
				if id, ok := fn.X.(*ast.Ident); ok {
					c.qual = id.Name
				} else {
					c.qual = "?" // a method on a value: never one of the package functions guarded here
				}
			case *ast.Ident:
				c.name = fn.Name
			}
			if names[c.name] {
				out = append(out, c)
			}
			return true
		})
	})
	return out
}

const replacementDir = "internal/redactors/replacement"

func TestNoProductionCodeDrawsASyntheticValueWithoutAScope(t *testing.T) {
	for _, c := range productionCalls(t, map[string]bool{"Synthetic": true, "SyntheticName": true}) {
		if c.of("replacement", replacementDir) {
			t.Errorf("%s: replacement.%s is one independent draw; write synthetic values through "+
				"Generate, Render or RenderGroup with the invocation's scope (#886)", c.pos, c.name)
		}
	}
}

func TestNoProductionCallPassesANilScopeForSynthetic(t *testing.T) {
	checked := 0
	for _, c := range productionCalls(t, map[string]bool{"Generate": true, "Render": true, "RenderGroup": true}) {
		if !c.of("replacement", replacementDir) {
			continue
		}
		checked++
		if len(c.call.Args) != 4 {
			t.Errorf("%s: replacement.%s with %d arguments; the guard expects (…, strategy, scope)", c.pos, c.name, len(c.call.Args))
			continue
		}
		if id, ok := c.call.Args[3].(*ast.Ident); !ok || id.Name != "nil" {
			continue
		}
		// A nil scope is allowed only beside a strategy that cannot be synthetic, named as a constant.
		st, ok := c.call.Args[2].(*ast.SelectorExpr)
		if !ok || (st.Sel.Name != "RedactionFormatPreserving" && st.Sel.Name != "RedactionSimple") {
			t.Errorf("%s: replacement.%s passes a nil scope with a strategy that may be synthetic; pass the "+
				"redactor's scope (#886)", c.pos, c.name)
		}
	}
	if checked == 0 {
		t.Fatal("found no replacement.Generate/Render/RenderGroup call: the guard is not looking at the code")
	}
}

func TestNoProductionCodeSeedsTheSyntheticScope(t *testing.T) {
	// The pkg/redact Engine has a test-only seed seam (#1070); the walk must reach its production
	// source, so a seeded scope built there would be caught. The walk reads every non-test file, so
	// pkg/redact/engine.go is in it as long as it exists and parses.
	if _, err := os.Stat(filepath.Join(moduleRoot(t), "pkg", "redact", "engine.go")); err != nil {
		t.Fatalf("pkg/redact/engine.go is not where the guard looks: %v", err)
	}
	if !productionFileWalked(t, "pkg/redact/engine.go") {
		t.Fatal("the production walk did not reach pkg/redact/engine.go: the guard is not looking at the Engine")
	}
	for _, c := range productionCalls(t, map[string]bool{"NewSeededSyntheticScope": true}) {
		if c.of("redactors", "internal/redactors") {
			t.Errorf("%s: a seeded synthetic scope outside a test makes every synthetic value a function of a constant", c.pos)
		}
	}
}

// productionFileWalked reports whether productionCalls' walk parses the module-relative file: it
// holds at least one call expression (any name) in a non-test file.
func productionFileWalked(t *testing.T, rel string) bool {
	t.Helper()
	for _, c := range productionCalls(t, map[string]bool{"NewPlainTextRedactor": true}) {
		if c.file == rel {
			return true
		}
	}
	return false
}

// TestOnlyCmdBuildsAKeyedSyntheticScope is the twin of TestNoProductionCodeSeedsTheSyntheticScope for
// the operator-keyed scope (#1111). A keyed scope makes every synthetic value a function of the key it
// is given, so the key has to come from the operator, and the CLI is the only code that takes one from
// the operator. Any reference to NewKeyedSyntheticScope in a non-test file outside cmd/ fails: a call, a
// function value, a call through a renamed import. So no library entry point (pkg/scan, pkg/redact,
// internal/core) and no default in this package can start building one without this test failing.
func TestOnlyCmdBuildsAKeyedSyntheticScope(t *testing.T) {
	const name = "NewKeyedSyntheticScope"

	// The finder sees every spelling of a reference: here a function value and a call, both through
	// a renamed import.
	fset := token.NewFileSet()
	probe, err := parser.ParseFile(fset, "probe.go", `package probe

import r "github.com/awslabs/ferret-scan/v2/internal/redactors"

var build = r.NewKeyedSyntheticScope

func f(k []byte) { _, _ = r.NewKeyedSyntheticScope(k) }
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := identReferences(fset, probe, name); len(got) != 2 {
		t.Fatalf("the finder saw %d of the probe's 2 references: the guard would miss a caller", len(got))
	}

	declared, cmdUsesRedactors := false, false
	walkProductionFiles(t, func(rel string, fset *token.FileSet, file *ast.File) {
		if rel == "internal/redactors/synthetic_scope.go" {
			declared = declaresFunc(file, name)
		}
		if strings.HasPrefix(rel, "cmd/") {
			cmdUsesRedactors = cmdUsesRedactors || importsPath(file, "github.com/awslabs/ferret-scan/v2/internal/redactors")
			return
		}
		for _, pos := range identReferences(fset, file, name) {
			t.Errorf("%s: %s outside cmd/; a keyed scope's key must come from the operator, and only the "+
				"CLI takes one (#1111)", pos, name)
		}
	})
	if !declared {
		t.Fatalf("internal/redactors/synthetic_scope.go does not declare %s: the guard looks for a name nothing has", name)
	}
	if !cmdUsesRedactors {
		t.Fatal("the walk reached no file under cmd/ that imports internal/redactors: the guard is not looking at the CLI")
	}
}

// identReferences returns the position of every identifier named name in file, except the name of a
// function the file declares: a call, a function value and a selector through any import name all
// count.
func identReferences(fset *token.FileSet, file *ast.File, name string) []token.Position {
	declaration := map[*ast.Ident]bool{}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == name {
			declaration[fd.Name] = true
		}
	}
	var out []token.Position
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name && !declaration[id] {
			out = append(out, fset.Position(id.Pos()))
		}
		return true
	})
	return out
}

// declaresFunc reports whether file declares a function (not a method) named name.
func declaresFunc(file *ast.File, name string) bool {
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == name {
			return true
		}
	}
	return false
}

// importsPath reports whether file imports the package at path, under any name.
func importsPath(file *ast.File, path string) bool {
	for _, spec := range file.Imports {
		if strings.Trim(spec.Path.Value, "`\"") == path {
			return true
		}
	}
	return false
}
