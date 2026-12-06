// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package xmpmeta

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const xmp1157Head = `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"` +
	` xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/" xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"` +
	` xmlns:ex="http://example.test/ns/"><rdf:Description rdf:about="">`
const xmp1157Tail = `</rdf:Description></rdf:RDF></x:xmpmeta>`

func xmp1157Fields(t *testing.T, body string) []Field {
	t.Helper()
	f, _ := Fields([]byte(xmp1157Head + body + xmp1157Tail))
	return f
}

// The standard XMP array forms put the text in rdf:li; it belongs to the property that holds the
// container (#1157).
func TestXMP1157ArrayFormsAreLabelledByTheirProperty(t *testing.T) {
	got := xmp1157Fields(t, `<dc:creator><rdf:Seq><rdf:li>Ann One</rdf:li><rdf:li>Bob Two</rdf:li></rdf:Seq></dc:creator>`+
		`<dc:title><rdf:Alt><rdf:li xml:lang="x-default">Plan</rdf:li><rdf:li xml:lang="de">Plan DE</rdf:li></rdf:Alt></dc:title>`+
		`<dc:description><rdf:Alt><rdf:li xml:lang="x-default">About</rdf:li></rdf:Alt></dc:description>`+
		`<pdf:Keywords>one, two</pdf:Keywords>`+
		`<dc:publisher><rdf:Bag><rdf:li>Press</rdf:li></rdf:Bag></dc:publisher>`)
	want := []Field{
		{"creator", "Ann One"}, {"creator", "Bob Two"}, {"title", "Plan"}, {"title", "Plan DE"},
		{"description", "About"}, {"Keywords", "one, two"}, {"publisher", "Press"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

// A structured entry (rdf:parseType="Resource") keeps its own property names, and one off the
// allow list inside a container is still not returned.
func TestXMP1157NestedResourceEntries(t *testing.T) {
	got := xmp1157Fields(t, `<dc:creator><rdf:Seq><rdf:li rdf:parseType="Resource"><ex:internalId>12345678901</ex:internalId>`+
		`<Iptc4xmpCore:CiTelWork>+1 555 0100</Iptc4xmpCore:CiTelWork></rdf:li></rdf:Seq></dc:creator>`)
	want := []Field{{"CiTelWork", "+1 555 0100"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestXMP1157OffListContainerTextIsNotReturned(t *testing.T) {
	got := xmp1157Fields(t, `<ex:history><rdf:Seq><rdf:li>saved by 4155551234</rdf:li></rdf:Seq></ex:history>`+
		`<dc:identifier><rdf:Bag><rdf:li>449871234</rdf:li></rdf:Bag></dc:identifier>`)
	if len(got) != 0 {
		t.Errorf("got %v, want nothing", got)
	}
}

// Attribute shorthand and plain element text are read as before, and text after a closing tag is
// still nobody's value.
func TestXMP1157PlainTextAndAttributesUnchanged(t *testing.T) {
	got := xmp1157Fields(t, `<dc:title>Plain</dc:title><pdf:Producer>Writer 1</pdf:Producer>`)
	want := []Field{{"title", "Plain"}, {"Producer", "Writer 1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	tail := xmp1157Fields(t, `<ex:wrap><dc:title>Inner</dc:title>stray text</ex:wrap>`)
	if !reflect.DeepEqual(tail, []Field{{"title", "Inner"}}) {
		t.Errorf("tail text: got %v", tail)
	}
}

func TestXMP1157MaxFieldsStillEnforced(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`<dc:creator><rdf:Bag>`)
	for i := 0; i < MaxFields+10; i++ {
		fmt.Fprintf(&sb, "<rdf:li>name %d</rdf:li>", i)
	}
	sb.WriteString(`</rdf:Bag></dc:creator>`)
	got, truncated := Fields([]byte(xmp1157Head + sb.String() + xmp1157Tail))
	if len(got) != MaxFields || !truncated {
		t.Errorf("len=%d truncated=%v, want %d and true", len(got), truncated, MaxFields)
	}
}
