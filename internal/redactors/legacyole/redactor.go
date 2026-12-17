// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package legacyole redacts legacy Office documents (.doc/.xls/.ppt).
//
// These are OLE Compound File Binary containers, not ZIPs, so the OOXML redactor
// does not apply. Before this package they had no redactor at all: a scan found
// sensitive values, reported them, and then told the user "no redactor
// registered for file type: .doc" while the original values stayed in cleartext.
//
// # Why in-place patching rather than rebuilding the container
//
// A CFB file is a sector-addressed filesystem: a header, a FAT chain, directory
// entries carrying each stream's start sector and byte length, and — inside the
// property streams — length-prefixed values. Rewriting it means keeping all of
// that consistent, and getting it wrong produces a file Word refuses to open. A
// corrupt document that *looks* redacted is worse than an honest refusal, which
// is why the PDF redactor declines rather than guessing.
//
// There is a third option, and it is the one used here: overwrite the match
// bytes with a replacement of THE SAME BYTE LENGTH. No stream changes size, so
// every offset, chain and length prefix stays exactly as the original file wrote
// it. Nothing needs to be recomputed because nothing moved.
//
// Verified on a real 674KB .doc: file size identical, 48 bytes changed, all
// inside stream data with the header/FAT/directory untouched, and the result read
// back correctly by two independent parsers — `file(1)` reported it as a valid
// Composite Document with the redacted application name, and macOS `textutil`
// (Apple's own Word reader) converted it to text showing the mask in place of the
// original phrase.
//
// # The strategy constraint this creates
//
// Same-length is a hard requirement, and the "simple" placeholder cannot meet it:
// "[SSN-REDACTED]" is 14 bytes against an 11-byte SSN. Truncating the token is not
// an option either, so simple writes a same-length '*' mask of the value: the only
// same-length rendering that keeps nothing of it, which is what simple promises.
// format_preserving writes the rendering a .docx gets, falling back to the mask
// when even that would not fit. Both come from tagmeta.SameLengthRendering, the
// one renderer every same-length redactor shares.
//
// simple used to be rendered as format_preserving here, so the two strategies
// wrote byte-identical files and simple kept a card's last four digits, an
// email's first character and domain and a phone's last four (#863).
package legacyole

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/awslabs/ferret-scan/v2/internal/detector"
	"github.com/awslabs/ferret-scan/v2/internal/observability"
	"github.com/awslabs/ferret-scan/v2/internal/redactors"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/replacement"
	"github.com/awslabs/ferret-scan/v2/internal/redactors/tagmeta"
)

// maskByte is what a value becomes when no length-preserving replacement fits.
// '*' matches the character FormatPreserving already uses, so a masked value
// looks the same whichever path produced it.
const maskByte = '*'

// LegacyOLERedactor redacts .doc/.xls/.ppt by same-length in-place overwrite.
type LegacyOLERedactor struct {
	observer      observability.Observer
	outputManager *redactors.OutputStructureManager
}

// NewLegacyOLERedactor creates a redactor for legacy Office documents.
func NewLegacyOLERedactor(outputManager *redactors.OutputStructureManager, observer observability.Observer) *LegacyOLERedactor {
	if observer == nil {
		observer = observability.NewStandardObserver(observability.ObservabilityMetrics, nil)
	}
	return &LegacyOLERedactor{observer: observer, outputManager: outputManager}
}

// GetName returns the name of the redactor.
func (r *LegacyOLERedactor) GetName() string { return "legacy_ole_redactor" }

// GetComponentName returns the component name for observability.
func (r *LegacyOLERedactor) GetComponentName() string { return "legacy_ole_redactor" }

// GetSupportedTypes returns the legacy Office types this redactor handles.
func (r *LegacyOLERedactor) GetSupportedTypes() []string {
	return []string{"doc", ".doc", "xls", ".xls", "ppt", ".ppt"}
}

// GetSupportedStrategies reports which strategies this redactor can honour.
//
// Synthetic is excluded deliberately. It generates a plausible fake value whose
// length is unrelated to the original, and this redactor cannot change a stream's
// length. Claiming support and then silently masking instead would misreport what
// the output contains, so the strategy is declined and the caller can choose
// another rather than be surprised.
//
// Until #863 the declaration was all there was: nothing read it. Both dispatchers now
// enforce it (RedactionManager.RedactorFor), and RedactDocument refuses an undeclared
// strategy itself before reading the file, as audio and video do
// (redactors.CheckStrategy): a top-level .doc, .xls or .ppt asked for synthetic is
// refused, disclosed and written nowhere, and a legacy part embedded in a .docx is
// refused with its container. A top-level file used to be written under synthetic with
// a same-length mask at exit 0.
func (r *LegacyOLERedactor) GetSupportedStrategies() []redactors.RedactionStrategy {
	return []redactors.RedactionStrategy{
		redactors.RedactionSimple,
		redactors.RedactionFormatPreserving,
	}
}

// ExplainStrategyRefusal is why a strategy left out of GetSupportedStrategies is refused, appended
// to the refusal wherever it is made (redactors.StrategyRefusalExplainer).
func (r *LegacyOLERedactor) ExplainStrategyRefusal(s redactors.RedactionStrategy) string {
	return tagmeta.RefusalReason(s)
}

// RedactDocument writes a redacted copy of an OLE document to outputPath.
func (r *LegacyOLERedactor) RedactDocument(originalPath string, outputPath string, matches []detector.Match, strategy redactors.RedactionStrategy) (*redactors.RedactionResult, error) {
	var finishTiming func(bool, map[string]interface{})
	if r.observer != nil {
		finishTiming = r.observer.StartTiming(r.GetComponentName(), "redact_document", originalPath)
	} else {
		finishTiming = func(bool, map[string]interface{}) {}
	}
	defer finishTiming(true, map[string]interface{}{
		"output_path": outputPath,
		"match_count": len(matches),
		"strategy":    strategy.String(),
	})

	start := time.Now()

	// Refuse an undeclared strategy before anything is read or written, whichever dispatcher
	// called. See GetSupportedStrategies.
	if err := redactors.CheckStrategy(r, strategy, matches); err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(originalPath) // #nosec G304 -- path vetted by the router
	if err != nil {
		return nil, fmt.Errorf("failed to read legacy Office file: %w", err)
	}

	// Confirm this really is a compound file before touching bytes. Redacting by
	// pattern overwrite on a file that is not what we think it is would corrupt
	// arbitrary content.
	if !isCompoundFile(raw) {
		return nil, fmt.Errorf("not an OLE compound file: %s", filepath.Base(originalPath))
	}

	// Map every stream's LOGICAL bytes onto the file, so redaction searches the same
	// reassembled bytes the extractor read. A stream is a chain of sectors that need
	// not be adjacent, so a value can be contiguous in the stream and split across
	// distant sectors on disk — see streammap.go.
	layout, err := parseCFBLayout(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to map OLE streams: %w", err)
	}

	modified := append([]byte(nil), raw...)
	var mappings []redactors.RedactionMapping

	// The logical bytes of each stream, read once. Values are searched here and
	// written back through the chain, and the cache is updated after each write so a
	// later match cannot be found in bytes an earlier one already masked.
	logical := make([][]byte, len(layout.streams))
	for i, s := range layout.streams {
		logical[i] = s.readLogical(modified)
	}

	// Normalize the match set before searching the streams for it. BOTH of these rewrite
	// matches whose Text does not occur in the document, and this redactor locates a value
	// by searching for m.Text in each CFB stream's logical bytes — so an un-normalized
	// match silently masks nothing.
	//
	// A consolidated cluster's Text is a rendered summary present in no stream
	// (ExpandClusterMatches, #289). A bounded consolidated text — the
	// INTELLECTUAL_PROPERTY "... [+N more matches on line]" display form — is likewise
	// absent, and RestoreBoundedMatchText was NEVER called here at all: this redactor got
	// the cluster expansion without its sibling, so a bounded legal-notice consolidation in
	// a legacy .doc was located by nothing and the whole line survived.
	//
	// Order matters and matches the other paths: expand first, then restore, then resolve overlaps.
	matches = redactors.ExpandClusterMatches(matches)
	matches = redactors.RestoreBoundedMatchText(matches)

	// ONE WRITE PER OVERLAP GROUP, longest value first.
	//
	// This redactor used to have no overlap pass at all -- the comment here deferred to "the caller's
	// overlap resolution", and the only callers of ResolveOverlaps were the plaintext and Office
	// redactors -- so values were overwritten in INPUT order, each searched for in bytes earlier
	// overwrites had already masked. For "Located at 100 Martin Luther King Blvd" the PERSON_NAME
	// sorts first by check name, so the name was masked, the address could no longer be found, and
	// "100 ****************** Blvd" was written at exit 0. Containment leaked here even though it
	// never leaked in .txt or .docx. Now the same groups every writer uses are each written once over
	// their union (see legacyWriteUnits), and the units are applied longest first, so a short value
	// reported on another line cannot carve a longer one before the longer one is written (#773).
	units := legacyWriteUnits(matches, strategy)

	// The typed scalars of the property sets, read once from the original bytes. A reported number,
	// date or flag has no text in any stream, so it is located here by its decoded text and
	// overwritten with zeros (typedprops.go, #915).
	typed := typedPropertyValues(layout, logical)

	// The streams as they were before any write, read only if a value is not located: whether it
	// was in the file at all decides whether "not located" is a miss or an earlier unit's redaction.
	var original [][]byte
	inOriginal := func(value string) bool {
		if original == nil {
			original = make([][]byte, len(layout.streams))
			for i, s := range layout.streams {
				original[i] = s.readLogical(raw)
			}
		}
		return presentIn(original, typed, value)
	}
	var notFound []unrewrittenValue

	for _, u := range units {
		m := u.match
		if m.Text == "" {
			continue
		}
		repl := u.replacement
		n, narrowN := 0, 0
		for i, s := range layout.streams {
			nn, wn := overwriteEachEncoding(modified, s, logical[i], m.Text, repl)
			n += nn + wn
			narrowN += nn
		}
		zeroed, zeroText := zeroTypedValues(modified, layout, logical, typed, m.Text)
		if n+zeroed == 0 {
			if u.group.IsGroup() && reportedIn(m, originalPath) && !inOriginal(m.Text) {
				// A group is several reported values sharing bytes. One that was reported in this
				// file and whose union is in none of its streams cannot be written whole, and
				// leaving it is not a disclosed limitation of one value but a partial redaction of
				// several, so the file is refused (#773).
				// Types only: this message reaches stderr and every output format.
				return nil, fmt.Errorf("refusing to write %s: an overlapping group of %d findings (types %s) was not found verbatim in any stream",
					filepath.Base(outputPath), len(u.group.Members), strings.Join(u.group.MemberTypes(matches), ", "))
			}
			r.logEvent("legacy_match_not_located", false, map[string]interface{}{
				"match_type":   m.Type,
				"match_length": len(m.Text),
			})
			// The same value reported on another line, or a longer value holding it, was overwritten
			// by an earlier unit, so finding nothing here is that redaction. A value that was in none
			// of the original bytes is one this redactor cannot reach at all, and the copy would keep
			// it wherever it really is: it used to be skipped with only the log line above.
			//
			// Only for a value reported in THIS file. A container hands an embedded part every match
			// it found (office/embedded.go), so its body's values are in none of the part's streams by
			// construction, and they carry the container's name rather than this file's.
			if reportedIn(m, originalPath) && !inOriginal(m.Text) {
				notFound = append(notFound, unrewrittenValue{types: []string{m.Type}})
			}
			continue
		}
		text := writtenText(m.Text, repl, narrowN)
		method := "ole_logical_stream_overwrite"
		if n == 0 {
			text, method = zeroText, "ole_typed_property_zeroed"
		}
		mapping := redactors.RedactionMapping{
			RedactedText: text,
			Position:     redactors.TextPosition{Line: m.LineNumber},
			DataType:     m.Type,
			Strategy:     strategy,
			Masked:       tagmeta.WrittenAsMask(m.Text, m.Type, text, strategy),
			Confidence:   m.Confidence,
			Metadata: map[string]interface{}{
				"occurrences":     n + zeroed,
				"position_method": method,
			},
		}
		if u.group.IsGroup() {
			mapping.Metadata[redactors.OverlapGroupKindKey] = u.group.Kind.String()
			mapping.Metadata[redactors.OverlapMemberTypesKey] = u.group.MemberTypes(matches)
		}
		mappings = append(mappings, mapping)
	}

	// Relocate every value in what is about to be written (relocate.go). A value still readable in
	// it, or one that was never in the file's bytes, is a value this copy would keep, and writing it
	// as "redacted" is the silent survivor #915 measured; refuse instead, as for a group above.
	if err := refuseUnrewritten(outputPath, notFound,
		stillPresent(units, matches, logical, typedPropertyValues(layout, logical))); err != nil {
		return nil, err
	}

	if len(modified) != len(raw) {
		// Structural invariant. Same-length overwrite is the entire reason the
		// container stays valid, so a size change means a bug that would ship a
		// corrupt document.
		return nil, fmt.Errorf("internal error: OLE redaction changed file size from %d to %d bytes",
			len(raw), len(modified))
	}

	if r.outputManager != nil {
		if err := r.outputManager.EnsureDirectoryExists(outputPath); err != nil {
			return nil, fmt.Errorf("failed to ensure output directory: %w", err)
		}
	}
	// #nosec G306 -- 0600 keeps the redacted copy as restricted as the redactors
	// for every other format write theirs.
	if err := os.WriteFile(outputPath, modified, 0o600); err != nil {
		return nil, fmt.Errorf("failed to write redacted file: %w", err)
	}

	return &redactors.RedactionResult{
		Success:          true,
		RedactedFilePath: outputPath,
		RedactionMap:     mappings,
		ProcessingTime:   time.Since(start),
		Confidence:       overallConfidence(mappings),
		Error:            nil,
	}, nil
}

func (r *LegacyOLERedactor) logEvent(op string, success bool, meta map[string]interface{}) {
	if r.observer == nil {
		return
	}
	r.observer.LogOperation(observability.StandardObservabilityData{
		Component: r.GetComponentName(),
		Operation: op,
		Success:   success,
		Metadata:  meta,
	})
}

// legacyWriteUnit is one value this redactor overwrites: a single match, or an overlap group's union.
type legacyWriteUnit struct {
	match       detector.Match // the representative; for a group, its Text is the union
	replacement string
	group       redactors.OverlapGroup
}

// legacyWriteUnits groups the matches as every writer does, renders each group at the same byte
// length, and orders the overwrites longest value first.
//
// The rendering is tagmeta's same-length rule: under format_preserving, replacement.RenderGroup's
// rendering of the union; under simple (whose placeholder is not length-preserving), a mask, as for
// a single value. Under format_preserving a group of DIFFERENT types crossing each other is masked
// whole, as tagmeta masks every merged span; a contained group keeps its widest member's rendering,
// as in .txt and .docx; an identical group keeps a digit only if every member would. A rendering
// that does not fit the union's length falls back to a mask, as a single value's always has.
//
// Replacement here is by value -- every occurrence of a text in every stream -- so, as in the Office
// redactor, a value a group touches takes the stricter of the renderings that carry it.
//
// Longest first, then by text, then by first member, so the order is total and independent of how
// the matches arrived. It used to be input order: a PERSON_NAME reported alone on one line masked
// the same name inside an address reported on another, before the address could be found.
func legacyWriteUnits(matches []detector.Match, strategy redactors.RedactionStrategy) []legacyWriteUnit {
	groups := redactors.ResolveOverlaps(matches)
	units := make([]legacyWriteUnit, 0, len(groups))
	renderings := make([]replacement.Rendering, 0, len(groups))
	for _, g := range groups {
		u := legacyWriteUnit{match: g.Unit(matches), group: g}
		var r replacement.Rendering
		if g.IsGroup() {
			r = tagmeta.SameLengthGroupRendering(g, matches, strategy)
		} else {
			r = tagmeta.SameLengthRendering(u.match.Text, u.match.Type, strategy)
		}
		u.replacement = r.Text
		units = append(units, u)
		renderings = append(renderings, r)
	}

	// Per value, the stricter rendering wins where a group touches it.
	type choice struct {
		best    int
		grouped bool
	}
	byText := make(map[string]*choice, len(units))
	for i := range units {
		c, ok := byText[units[i].match.Text]
		if !ok {
			byText[units[i].match.Text] = &choice{best: i, grouped: units[i].group.IsGroup()}
			continue
		}
		c.grouped = c.grouped || units[i].group.IsGroup()
		ri, rb := renderings[i], renderings[c.best]
		if ri.Kept() < rb.Kept() || (ri.Kept() == rb.Kept() && units[i].group.IsGroup() && !units[c.best].group.IsGroup()) {
			c.best = i
		}
	}
	for i := range units {
		if c := byText[units[i].match.Text]; c.grouped {
			units[i].replacement = units[c.best].replacement
		}
	}

	sort.SliceStable(units, func(i, j int) bool {
		a, b := units[i], units[j]
		if len(a.match.Text) != len(b.match.Text) {
			return len(a.match.Text) > len(b.match.Text)
		}
		if a.match.Text != b.match.Text {
			return a.match.Text < b.match.Text
		}
		return a.group.Members[0] < b.group.Members[0]
	})
	return units
}

// overwriteEachEncoding replaces every occurrence of value inside one stream's LOGICAL
// bytes, writing each replacement back through the stream's sector chain, and
// returns how many it replaced in the 8-bit and in the UTF-16LE encoding, since each
// is written with a replacement of its own.
//
// Both encodings are searched, and each needs a replacement of its own byte width:
// "José" is 5 bytes as UTF-8 but 8 as UTF-16LE. The logical slice is updated in
// step with the file so a later match cannot be found in bytes already masked.
func overwriteEachEncoding(raw []byte, s streamExtent, logical []byte, value, repl string) (narrowCount, wideCount int) {
	narrow := []byte(value)
	narrowRepl := []byte(repl)
	if len(narrow) > 0 && len(narrow) == len(narrowRepl) {
		narrowCount = replaceLogical(raw, s, logical, narrow, narrowRepl)
	}

	wide := toUTF16LE(value)
	if len(wide) == 0 {
		return narrowCount, 0
	}
	wideCount = replaceLogical(raw, s, logical, wide, wideReplacement(value, repl))
	return narrowCount, wideCount
}

// wideReplacement is what overwrites value's UTF-16LE form: repl's own encoding when it has the
// same width, otherwise a mask of that width. A same-length overwrite is what keeps every sector
// offset valid, so when the format-preserving replacement does not encode to the same width a mask
// of the correct width is used instead: "José" is 5 bytes and 4 code units, and its 5-byte mask
// would be 10 bytes wide.
func wideReplacement(value, repl string) []byte {
	wide, wideRepl := toUTF16LE(value), toUTF16LE(repl)
	if len(wideRepl) != len(wide) {
		wideRepl = bytes.Repeat([]byte{maskByte, 0x00}, len(wide)/2)
	}
	return wideRepl
}

// writtenText is the text a unit's overwrite left where the value was found: repl in the 8-bit
// encoding, and, for a value found only as UTF-16LE, what wideReplacement wrote there read back as
// text, which is a shorter mask when repl does not encode to the value's width. It is what the audit
// entry records (#865): "José Ramírez" in a UTF-16 property under simple is overwritten with 12
// '*' code units, not repl's 14 bytes.
func writtenText(value, repl string, narrowCount int) string {
	if narrowCount > 0 {
		return repl
	}
	b := wideReplacement(value, repl)
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

// replaceLogical finds every occurrence of pat in a stream's logical bytes, overlapping ones
// included, and writes rep back through the sector chain (#916, overlapping_occurrences_test.go).
func replaceLogical(raw []byte, s streamExtent, logical, pat, rep []byte) int {
	if len(pat) == 0 || len(pat) != len(rep) {
		return 0
	}
	count := 0
	off := 0
	for off <= len(logical)-len(pat) {
		i := bytes.Index(logical[off:], pat)
		if i < 0 {
			break
		}
		at := off + i
		if !s.writeLogical(raw, at, rep) {
			// Unwritable (a truncated or inconsistent chain). Skip past it rather
			// than spin, and leave the count alone so the caller does not report a
			// redaction that did not happen.
			off = at + 1
			continue
		}
		// Keep the logical view in step; resume one byte on, as rep may keep an overlap's bytes.
		copy(logical[at:at+len(rep)], rep)
		off = at + 1
		count++
	}
	return count
}

// toUTF16LE encodes a string the way legacy Office stores wide text: UTF-16
// little-endian, with surrogate pairs for anything outside the BMP.
//
// This used to bail out and return nil for any non-ASCII rune, which was a
// cleartext leak rather than a limitation. Legacy Word stores property values and
// much of its body text as UTF-16LE, so for a name like "José Ramírez" the
// redactor's ASCII pass searched the UTF-8 bytes (absent from the file) and the
// wide pass was skipped entirely — overwriteAll found nothing, and RedactDocument
// reported Success with zero mappings while the name stayed in the output. Any
// non-ASCII author, company or body value was affected, which is most of the world's
// names.
//
// The encoding must be exact rather than approximate: a wrong pattern would either
// miss the value (a leak) or match unrelated bytes (corruption). utf16.Encode
// handles the surrogate cases that hand-rolling gets wrong.
func toUTF16LE(s string) []byte {
	if s == "" {
		return nil
	}
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// isCompoundFile reports whether b starts with the CFB signature.
func isCompoundFile(b []byte) bool {
	sig := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	return len(b) >= len(sig) && bytes.Equal(b[:len(sig)], sig)
}

// overallConfidence averages the mapping confidences, matching what the other
// redactors report.
func overallConfidence(mappings []redactors.RedactionMapping) float64 {
	if len(mappings) == 0 {
		return 1.0
	}
	total := 0.0
	for _, m := range mappings {
		total += m.Confidence
	}
	return total / float64(len(mappings))
}

// compile-time check that this satisfies the interface the manager requires.
var _ redactors.Redactor = (*LegacyOLERedactor)(nil)
