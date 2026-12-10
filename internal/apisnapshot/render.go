// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package apisnapshot

import (
	"errors"
	"fmt"
	"go/types"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// renderer collects the lines of one package and every reason it could not render one.
type renderer struct {
	pkg      *types.Package
	prefix   string
	lines    map[string]bool
	problems map[string]bool
}

// render returns the sorted feature lines of pkg's exported identifiers.
func render(pkg *types.Package) ([]string, error) {
	r := &renderer{
		pkg:      pkg,
		prefix:   "pkg " + pkg.Path() + ", ",
		lines:    map[string]bool{},
		problems: map[string]bool{},
	}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch obj := obj.(type) {
		case *types.Const:
			r.emit("const %s %s = %s", name, r.typ(obj.Type(), name), obj.Val().ExactString())
		case *types.Var:
			r.emit("var %s %s", name, r.typ(obj.Type(), name))
		case *types.Func:
			r.emit("func %s%s", name, r.signature(obj.Type().(*types.Signature), name))
		case *types.TypeName:
			r.typeName(obj)
		default:
			r.fail(name, "cannot render a %T", obj)
		}
	}
	if len(r.problems) > 0 {
		problems := make([]error, 0, len(r.problems))
		for _, p := range slices.Sorted(maps.Keys(r.problems)) {
			problems = append(problems, errors.New(p))
		}
		return nil, fmt.Errorf("apisnapshot: cannot render the API of %s:\n%w", pkg.Path(), errors.Join(problems...))
	}
	if len(r.lines) == 0 {
		return nil, fmt.Errorf("apisnapshot: %s has no exported API; an empty snapshot would compare equal to anything", pkg.Path())
	}
	return slices.Sorted(maps.Keys(r.lines)), nil
}

func (r *renderer) emit(format string, args ...any) {
	r.lines[r.prefix+fmt.Sprintf(format, args...)] = true
}

func (r *renderer) fail(where, format string, args ...any) {
	r.problems[fmt.Sprintf("  %s: %s", where, fmt.Sprintf(format, args...))] = true
}

// typeName renders a declared type: its kind line, its fields or methods, and its method sets.
func (r *renderer) typeName(tn *types.TypeName) {
	name := tn.Name()
	if tn.IsAlias() {
		if a, ok := tn.Type().(*types.Alias); ok && a.TypeParams().Len() > 0 {
			r.fail(name, "type parameters are not supported")
			return
		}
		r.emit("type %s = %s", name, r.typ(tn.Type(), name))
		return
	}
	named, ok := tn.Type().(*types.Named)
	if !ok {
		r.fail(name, "cannot render the declared type %T", tn.Type())
		return
	}
	if named.TypeParams().Len() > 0 {
		r.fail(name, "type parameters are not supported")
		return
	}
	switch u := named.Underlying().(type) {
	case *types.Struct:
		r.emit("type %s struct", name)
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if !f.Exported() {
				// Methods promoted through an unexported embedded field are in the method sets
				// below; exported fields promoted through one would have no line, so refuse them.
				if f.Embedded() && hasExportedField(f.Type(), map[types.Type]bool{}) {
					r.fail(name+"."+f.Name(), "exported fields promoted through the unexported embedded field %s are not supported", f.Name())
				}
				continue
			}
			if f.Embedded() {
				r.emit("type %s struct, embedded %s %s", name, f.Name(), r.typ(f.Type(), name+"."+f.Name()))
			} else {
				r.emit("type %s struct, %s %s", name, f.Name(), r.typ(f.Type(), name+"."+f.Name()))
			}
		}
		if types.Comparable(named) {
			r.emit("type %s struct, comparable", name)
		}
	case *types.Interface:
		if !u.IsMethodSet() {
			r.fail(name, "a type-set interface (a constraint) is not supported")
			return
		}
		var methods []string
		unexported := false
		for i := 0; i < u.NumMethods(); i++ {
			m := u.Method(i)
			if !m.Exported() {
				unexported = true
				continue
			}
			methods = append(methods, m.Name())
			r.emit("type %s interface, %s%s", name, m.Name(), r.signature(m.Type().(*types.Signature), name+"."+m.Name()))
		}
		slices.Sort(methods)
		if unexported {
			methods = append(methods, "unexported methods")
		}
		if len(methods) == 0 {
			r.emit("type %s interface {}", name)
		} else {
			r.emit("type %s interface { %s }", name, strings.Join(methods, ", "))
		}
		return
	default:
		underlying := r.typ(u, name)
		r.emit("type %s %s", name, underlying)
		if _, isArray := u.(*types.Array); isArray && types.Comparable(named) {
			r.emit("type %s %s, comparable", name, underlying)
		}
	}
	r.methodSets(named)
}

// hasExportedField reports whether a struct type, or a pointer to one, has an exported field,
// directly or through embedded fields: each is promoted into a struct that embeds the type.
func hasExportedField(t types.Type, seen map[types.Type]bool) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	s, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < s.NumFields(); i++ {
		f := s.Field(i)
		if f.Exported() || (f.Embedded() && hasExportedField(f.Type(), seen)) {
			return true
		}
	}
	return false
}

// methodSets renders the exported methods of N and of *N. Listing both makes a move from a pointer
// to a value receiver an addition (N gains the method, *N keeps it) and the reverse a removal.
func (r *renderer) methodSets(named *types.Named) {
	name := named.Obj().Name()
	for _, recv := range []struct {
		label string
		typ   types.Type
	}{{name, named}, {"*" + name, types.NewPointer(named)}} {
		ms := types.NewMethodSet(recv.typ)
		for i := 0; i < ms.Len(); i++ {
			m := ms.At(i).Obj()
			if !m.Exported() {
				continue
			}
			sig, ok := m.Type().(*types.Signature)
			if !ok {
				r.fail(name+"."+m.Name(), "cannot render a method of type %T", m.Type())
				continue
			}
			r.emit("method (%s) %s%s", recv.label, m.Name(), r.signature(sig, name+"."+m.Name()))
		}
	}
}

// signature renders a parameter list and results without names: "(T1, ...T2) (R1, R2)".
func (r *renderer) signature(sig *types.Signature, where string) string {
	if sig.TypeParams().Len() > 0 || sig.RecvTypeParams().Len() > 0 {
		r.fail(where, "type parameters are not supported")
		return "?"
	}
	var b strings.Builder
	b.WriteByte('(')
	params := sig.Params()
	for i := 0; i < params.Len(); i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		t := params.At(i).Type()
		if sig.Variadic() && i == params.Len()-1 {
			s, ok := types.Unalias(t).(*types.Slice)
			if !ok {
				r.fail(where, "a variadic parameter of type %T", t)
				return "?"
			}
			b.WriteString("...")
			t = s.Elem()
		}
		b.WriteString(r.typ(t, where))
	}
	b.WriteByte(')')
	results := sig.Results()
	switch results.Len() {
	case 0:
	case 1:
		b.WriteString(" " + r.typ(results.At(0).Type(), where))
	default:
		parts := make([]string, results.Len())
		for i := range parts {
			parts[i] = r.typ(results.At(i).Type(), where)
		}
		b.WriteString(" (" + strings.Join(parts, ", ") + ")")
	}
	return b.String()
}

// basicNames are the names of the basic kinds. byte and rune are the same kinds as uint8 and int32,
// so they print as those, whichever spelling the source used.
var basicNames = map[types.BasicKind]string{
	types.Bool: "bool", types.String: "string", types.UnsafePointer: "unsafe.Pointer",
	types.Int: "int", types.Int8: "int8", types.Int16: "int16", types.Int32: "int32", types.Int64: "int64",
	types.Uint: "uint", types.Uint8: "uint8", types.Uint16: "uint16", types.Uint32: "uint32",
	types.Uint64: "uint64", types.Uintptr: "uintptr",
	types.Float32: "float32", types.Float64: "float64", types.Complex64: "complex64", types.Complex128: "complex128",
	types.UntypedBool: "untyped bool", types.UntypedInt: "untyped int", types.UntypedRune: "untyped rune",
	types.UntypedFloat: "untyped float", types.UntypedComplex: "untyped complex",
	types.UntypedString: "untyped string", types.UntypedNil: "untyped nil",
}

// typ renders a type. A type declared in the package itself is unqualified; one from another
// package carries that package's import path.
func (r *renderer) typ(t types.Type, where string) string {
	switch t := t.(type) {
	case *types.Alias:
		if t.TypeArgs().Len() > 0 {
			r.fail(where, "type parameters are not supported")
			return "?"
		}
		return r.typ(types.Unalias(t), where)
	case *types.Basic:
		name, ok := basicNames[t.Kind()]
		if !ok {
			r.fail(where, "invalid type")
			return "?"
		}
		return name
	case *types.Named:
		if t.TypeArgs().Len() > 0 || t.TypeParams().Len() > 0 {
			r.fail(where, "type parameters are not supported")
			return "?"
		}
		obj := t.Obj()
		switch {
		case obj.Pkg() == nil: // error, comparable
			return obj.Name()
		case obj.Pkg() == r.pkg:
			return obj.Name()
		default:
			return obj.Pkg().Path() + "." + obj.Name()
		}
	case *types.Pointer:
		return "*" + r.typ(t.Elem(), where)
	case *types.Slice:
		return "[]" + r.typ(t.Elem(), where)
	case *types.Array:
		return "[" + strconv.FormatInt(t.Len(), 10) + "]" + r.typ(t.Elem(), where)
	case *types.Map:
		return "map[" + r.typ(t.Key(), where) + "]" + r.typ(t.Elem(), where)
	case *types.Chan:
		elem := r.typ(t.Elem(), where)
		switch t.Dir() {
		case types.SendOnly:
			return "chan<- " + elem
		case types.RecvOnly:
			return "<-chan " + elem
		default:
			// chan (<-chan T): without the parentheses it would read as chan<- (chan T).
			if c, ok := types.Unalias(t.Elem()).(*types.Chan); ok && c.Dir() == types.RecvOnly {
				return "chan (" + elem + ")"
			}
			return "chan " + elem
		}
	case *types.Signature:
		return "func" + r.signature(t, where)
	case *types.Struct:
		if t.NumFields() == 0 {
			return "struct{}"
		}
		fields := make([]string, t.NumFields())
		for i := range fields {
			f := t.Field(i)
			s := r.typ(f.Type(), where)
			if !f.Embedded() {
				s = f.Name() + " " + s
			}
			if tag := t.Tag(i); tag != "" {
				s += " " + strconv.Quote(tag)
			}
			fields[i] = s
		}
		return "struct{ " + strings.Join(fields, "; ") + " }"
	case *types.Interface:
		if !t.IsMethodSet() {
			r.fail(where, "a type-set interface (a constraint) is not supported")
			return "?"
		}
		if t.NumMethods() == 0 {
			return "any"
		}
		methods := make([]string, t.NumMethods())
		for i := range methods {
			m := t.Method(i)
			methods[i] = m.Name() + r.signature(m.Type().(*types.Signature), where)
		}
		slices.Sort(methods)
		return "interface{ " + strings.Join(methods, "; ") + " }"
	case *types.TypeParam, *types.Union:
		r.fail(where, "type parameters are not supported")
		return "?"
	default:
		r.fail(where, "cannot render a %T", t)
		return "?"
	}
}
