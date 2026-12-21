// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractofficelib

import "testing"

// #1267: the text of a legacy file has a field of its own. A property renderer reads LegacyBody, so
// the text is not offered as a property; Properties[LegacyBodyKey] holds the same string.
func TestLegacyBodyHasAFieldOfItsOwn(t *testing.T) {
	path := writeLegacyFixture(t, "report.doc", []legacyCFBStream{
		{Name: "WordDocument", Data: []byte("Contact the site manager before the visit\rComments\r")},
		{Name: "\x05SummaryInformation", Data: BuildSummaryInformation(map[uint32]string{SummaryPropAuthor: "Priya Raman"})},
	})
	md, err := ExtractMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if md.LegacyBody == "" || md.LegacyBody != md.Properties[LegacyBodyKey] {
		t.Errorf("LegacyBody %q, Properties[%s] %q", md.LegacyBody, LegacyBodyKey, md.Properties[LegacyBodyKey])
	}
	if md.Author != "Priya Raman" {
		t.Errorf("Author %q", md.Author)
	}
	// A file with no text recovered has neither.
	path = writeLegacyFixture(t, "props.doc", []legacyCFBStream{
		{Name: "\x05SummaryInformation", Data: BuildSummaryInformation(map[uint32]string{SummaryPropAuthor: "Priya Raman"})},
	})
	md, err = ExtractMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if md.LegacyBody != "" {
		t.Errorf("LegacyBody %q for a file with no text", md.LegacyBody)
	}
	if _, ok := md.Properties[LegacyBodyKey]; ok {
		t.Errorf("Properties holds %s for a file with no text", LegacyBodyKey)
	}
}
