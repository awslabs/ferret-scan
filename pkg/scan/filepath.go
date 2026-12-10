// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"path/filepath"
	"strings"
)

// The path rule of the file entry points (ScanFile, RedactFile, RedactFileContext).
//
// A path whose cleaned form still climbs above the working directory (`../in.docx`,
// `../../a/b.docx`) is resolved to an absolute path ONCE, at the top of the entry point,
// and the file is scanned by that path. Every other path -- absolute, or relative and
// staying at or below the working directory -- is passed on exactly as given.
//
// Why resolve rather than refuse. The Office metadata reader refuses a cleaned path with a
// leading ".." (validateFilePath in meta-extract-officelib), while the text reader accepts
// it. Before this rule a `../in.docx` therefore came back with the body read, the document
// properties and every embedded part dropped, and a result that said it was fully examined.
// Refusing the path in the library would turn a `../` path that works today for a text file
// into an error, which breaks the compatibility promise of this package; resolving changes
// only the case that was wrong. It adds no exposure: `/home/a/../../etc/x` is accepted
// already, and the library fronts no document root.
//
// The path the caller passed is what the result reports. The engine sees the resolved
// path, so the result's file names are mapped back before they are returned (see
// pathAlias.restore).

// pathEscapesBase reports whether p, once cleaned, still climbs above the directory it is
// relative to. It is the same test as the CLI's gate (cmd/path_traversal.go): a leading
// ".." segment, after the Windows volume name is dropped. The comparison is on the
// forward-slash form so one expression covers both separators; on Unix a backslash is a
// filename byte, and ToSlash leaves it alone.
func pathEscapesBase(p string) bool {
	c := filepath.Clean(p)
	c = c[len(filepath.VolumeName(c)):]
	s := filepath.ToSlash(c)
	return s == ".." || strings.HasPrefix(s, "../")
}

// pathAlias is the resolved form of a caller's path and the way back to the caller's own
// spelling.
type pathAlias struct {
	// given is the path the caller passed.
	given string
	// resolved is the path the engine is given. Equal to given when no resolution was needed.
	resolved string
}

// resolveFilePath applies the path rule. An error means the working directory could not be
// read, which is the only way filepath.Abs fails.
func resolveFilePath(given string) (pathAlias, error) {
	if !pathEscapesBase(given) {
		return pathAlias{given: given, resolved: given}, nil
	}
	abs, err := filepath.Abs(given)
	if err != nil {
		return pathAlias{}, err
	}
	return pathAlias{given: given, resolved: abs}, nil
}

// restore maps a file name the engine produced back to the caller's spelling: the resolved
// path itself, or the resolved path followed by an embedded-part suffix (`<path> -> <part>`).
// A name that does not start with the resolved path is returned as is. A prefix only
// counts when it ends the name or is followed by a space, so `/a/b.docx.bak` is not
// mistaken for `/a/b.docx`.
func (a pathAlias) restore(name string) string {
	if a.resolved == a.given || !strings.HasPrefix(name, a.resolved) {
		return name
	}
	rest := name[len(a.resolved):]
	if rest != "" && rest[0] != ' ' {
		return name
	}
	return a.given + rest
}

// restoreResult maps the file names of r back to the caller's spelling.
func (a pathAlias) restoreResult(r *Result) {
	if a.resolved == a.given || r == nil {
		return
	}
	for i := range r.Findings {
		r.Findings[i].Filename = a.restore(r.Findings[i].Filename)
		for j := range r.Findings[i].ClusterMembers {
			r.Findings[i].ClusterMembers[j].Filename = a.restore(r.Findings[i].ClusterMembers[j].Filename)
		}
	}
	for i := range r.NotExamined {
		r.NotExamined[i].Path = a.restore(r.NotExamined[i].Path)
		r.NotExamined[i].Detail = strings.ReplaceAll(r.NotExamined[i].Detail, a.resolved, a.given)
	}
	r.IncompleteReason = strings.ReplaceAll(r.IncompleteReason, a.resolved, a.given)
}
