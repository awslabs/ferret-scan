// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package payloadguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// #1124 static guard. fmt and slog print fields by reflection, so a struct that holds scanned
// content prints it unless it implements fmt.Formatter and slog.LogValuer. This test fails when a
// payload-bearing struct in the three public-facing packages lacks either method, so a new field
// or type cannot reopen the leak unnoticed.
//
// Payload-bearing is derived, not listed per type: a struct with a string field (or []string field)
// named like scanned content, or one that holds a payload-bearing struct of the same package in any
// field (directly, behind a pointer, slice or map). An unexported payload-bearing struct needs no
// methods of its own, because every exported struct that reaches it is payload-bearing and must
// implement both.

var payloadFieldNames = map[string]bool{
	"Text": true, "MatchText": true, "MatchedText": true, "FullLine": true, "BeforeText": true,
	"AfterText": true, "ContextBefore": true, "ContextAfter": true, "Content": true, "Value": true,
	"RedactedText": true, "Redacted": true,
}

// guardExempt lists the types that exist to hand the payload to the caller on purpose.
var guardExempt = map[string]bool{
	"redact.FindingWithMatchText": true, // the opt-in accessor's element type
	"scan.Redacted":               true, // the requested redacted output
}

// guardDirs maps a package label to its directory relative to this package.
var guardDirs = map[string]string{
	"redact":   "../../pkg/redact",
	"scan":     "../../pkg/scan",
	"detector": "../detector",
}

// pkgSrc is one package's non-test sources: file name -> source text.
type pkgSrc map[string]string

type pkgTypes struct {
	structs map[string]*ast.StructType
	methods map[string]map[string]bool // type name -> method names
}

func parsePkg(t *testing.T, src pkgSrc) pkgTypes {
	t.Helper()
	out := pkgTypes{structs: map[string]*ast.StructType{}, methods: map[string]map[string]bool{}}
	fset := token.NewFileSet()
	for name, text := range src {
		f, err := parser.ParseFile(fset, name, text, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					if ts, ok := sp.(*ast.TypeSpec); ok {
						if st, ok := ts.Type.(*ast.StructType); ok {
							out.structs[ts.Name.Name] = st
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil || len(d.Recv.List) == 0 {
					continue
				}
				recv := d.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if id, ok := recv.(*ast.Ident); ok {
					if out.methods[id.Name] == nil {
						out.methods[id.Name] = map[string]bool{}
					}
					out.methods[id.Name][d.Name.Name] = true
				}
			}
		}
	}
	return out
}

// mentions reports the identifiers a field type refers to.
func mentions(e ast.Expr) []string {
	var ids []string
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			ids = append(ids, id.Name)
		}
		return true
	})
	return ids
}

// isTextual reports whether a field type is string or []string.
func isTextual(e ast.Expr) bool {
	if a, ok := e.(*ast.ArrayType); ok {
		e = a.Elt
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "string"
}

// violations returns "pkg.Type: missing X" for each payload-bearing struct lacking Format or LogValue.
func violations(t *testing.T, label string, src pkgSrc) []string {
	t.Helper()
	p := parsePkg(t, src)
	bearing := map[string]bool{}
	for name, st := range p.structs {
		for _, fld := range st.Fields.List {
			if !isTextual(fld.Type) {
				continue
			}
			for _, n := range fld.Names {
				if payloadFieldNames[n.Name] {
					bearing[name] = true
				}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for name, st := range p.structs {
			if bearing[name] {
				continue
			}
			for _, fld := range st.Fields.List {
				for _, id := range mentions(fld.Type) {
					if bearing[id] && id != name {
						bearing[name] = true
						changed = true
					}
				}
			}
		}
	}
	var out []string
	for name := range bearing {
		if !ast.IsExported(name) || guardExempt[label+"."+name] {
			continue
		}
		for _, m := range []string{"Format", "LogValue"} {
			if !p.methods[name][m] {
				out = append(out, label+"."+name+": missing "+m)
			}
		}
	}
	sort.Strings(out)
	return out
}

func readPkg(t *testing.T, dir string) pkgSrc {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources in %s: %v", dir, err)
	}
	src := pkgSrc{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src[f] = string(b)
	}
	return src
}

func TestPayloadBearingTypesHavePayloadFreeFormat(t *testing.T) {
	for label, dir := range guardDirs {
		if v := violations(t, label, readPkg(t, dir)); len(v) > 0 {
			t.Errorf("payload-bearing types need a payload-free Format and LogValue (#1124):\n  %s", strings.Join(v, "\n  "))
		}
	}
	// Non-vacuity: the guard really sees the types it protects.
	for label, want := range map[string][]string{
		"detector": {"Match", "ContextInfo", "SuppressedMatch"},
		"scan":     {"Finding", "Result"},
		"redact":   {"Request", "Result"},
	} {
		p := parsePkg(t, readPkg(t, guardDirs[label]))
		for _, n := range want {
			if _, ok := p.structs[n]; !ok || !p.methods[n]["Format"] || !p.methods[n]["LogValue"] {
				t.Errorf("%s.%s: expected a struct with Format and LogValue", label, n)
			}
		}
	}
}

// Self-test: seeded violations must fail the guard, and the exemptions must hold.
func TestPayloadGuardCatchesSeededViolations(t *testing.T) {
	src := pkgSrc{"seed.go": `package seed
type Leaky struct{ Text string }
type Holder struct{ Items []Leaky }
type HalfDone struct{ FullLine string }
func (HalfDone) Format() {}
type Fine struct{ Count int }
type unexported struct{ MatchText string }
type Wraps struct{ u *unexported }
type Safe struct{ Value string }
func (Safe) Format() {}
func (Safe) LogValue() {}
`}
	got := strings.Join(violations(t, "seed", src), "|")
	for _, want := range []string{"seed.Leaky: missing Format", "seed.Leaky: missing LogValue",
		"seed.Holder: missing Format", "seed.HalfDone: missing LogValue", "seed.Wraps: missing Format"} {
		if !strings.Contains(got, want) {
			t.Errorf("guard missed %q; got %s", want, got)
		}
	}
	for _, bad := range []string{"seed.Fine", "seed.Safe", "seed.unexported", "seed.HalfDone: missing Format"} {
		if strings.Contains(got, bad) {
			t.Errorf("guard flagged %q; got %s", bad, got)
		}
	}
	ex := pkgSrc{"e.go": "package redact\ntype FindingWithMatchText struct{ MatchText string }\n"}
	if v := violations(t, "redact", ex); len(v) != 0 {
		t.Errorf("exempt type flagged: %v", v)
	}
}
