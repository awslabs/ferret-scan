// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package redactors

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestAuditLogAccessorsAndJSONRoundTrip(t *testing.T) {
	log := NewRedactionAuditLog("doc-1", "/in/a.txt", "/out/a.txt", "v-test")
	log.AddContentRedaction(ContentRedaction{TargetType: "body", DataType: "SSN", RedactedText: "[X]", Strategy: AuditMask, Confidence: 95, Line: 3})
	log.AddContentRedaction(ContentRedaction{TargetType: "body", DataType: "SSN", RedactedText: "[Y]", Strategy: AuditMask, Confidence: 90, Line: 4})
	log.AddContentRedaction(ContentRedaction{TargetType: "body", DataType: "EMAIL", RedactedText: "[Z]", Strategy: AuditMask, Confidence: 80, Line: 5})
	log.AddMetadataRedaction(MetadataRedaction{TargetType: "image", Field: "GPS", RedactedValue: "removed", Action: "removed"})
	log.AddMetadataRedaction(MetadataRedaction{TargetType: "image", Field: "Author", RedactedValue: "removed", Action: "removed"})

	if got := log.GetTotalRedactionCount(); got != 5 {
		t.Errorf("GetTotalRedactionCount() = %d, want 5", got)
	}
	ssn := log.GetContentRedactionsByDataType("SSN")
	if len(ssn) != 2 || ssn[0].Line != 3 || ssn[1].Line != 4 {
		t.Errorf("SSN redactions = %+v, want the two in insertion order", ssn)
	}
	if got := log.GetContentRedactionsByDataType("PASSPORT"); len(got) != 0 {
		t.Errorf("unknown data type returned %+v", got)
	}
	gps := log.GetMetadataRedactionsByField("GPS")
	if len(gps) != 1 || gps[0].Field != "GPS" {
		t.Errorf("GPS redactions = %+v", gps)
	}
	if got := log.GetMetadataRedactionsByField("Missing"); len(got) != 0 {
		t.Errorf("unknown field returned %+v", got)
	}

	summary := RedactionSummary{TotalRedactions: 5, DataTypes: []string{"SSN"}, Strategy: RedactionSimple, ProcessingTimeMs: 12.5, SuccessfulRedactions: 5}
	log.SetRedactionSummary(summary)
	if got := log.RedactionSummary; got.TotalRedactions != 5 || got.ProcessingTimeMs != 12.5 || len(got.DataTypes) != 1 {
		t.Errorf("SetRedactionSummary did not replace the summary: %+v", got)
	}

	raw, err := log.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back RedactionAuditLog
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("ToJSON output is not valid JSON: %v", err)
	}
	if back.DocumentID != "doc-1" || back.OriginalPath != "/in/a.txt" || back.RedactedPath != "/out/a.txt" ||
		len(back.ContentRedactions) != 3 || len(back.MetadataRedactions) != 2 || back.RedactionSummary.ProcessingTimeMs != 12.5 {
		t.Errorf("round trip lost data: %+v", back)
	}
	if !bytes.Contains(raw, []byte("\n  \"document_id\": \"doc-1\"")) {
		t.Errorf("ToJSON must be indented, got %.40q", raw)
	}
}

func TestCapabilitiesIsRedactableAndReason(t *testing.T) {
	c := Capabilities{
		Redactable:    []string{".txt", ".docx"},
		Unimplemented: map[string]string{".pdf": "no PDF writer"},
	}
	for ft, want := range map[string]bool{
		"txt": true, ".TXT": true, " docx ": true,
		"pdf": false, ".PDF": false, // declared but unimplemented
		"xyz": false, "": false, // unknown
	} {
		if got := c.IsRedactable(ft); got != want {
			t.Errorf("IsRedactable(%q) = %v, want %v", ft, got, want)
		}
	}
	if got := c.ReasonUnimplemented("PDF"); got != "no PDF writer" {
		t.Errorf("ReasonUnimplemented(PDF) = %q", got)
	}
	if got := c.ReasonUnimplemented("txt"); got != "" {
		t.Errorf("a redactable type has no reason, got %q", got)
	}
	if got := c.ReasonUnimplemented("unknown"); got != "" {
		t.Errorf("an unknown type has no reason, got %q", got)
	}
	// An entry in both lists is not redactable: Unimplemented wins.
	both := Capabilities{Redactable: []string{".pdf"}, Unimplemented: map[string]string{".pdf": "r"}}
	if both.IsRedactable("pdf") {
		t.Error("Unimplemented must override Redactable")
	}
}
