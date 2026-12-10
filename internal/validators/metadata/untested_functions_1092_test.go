// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"reflect"
	"sort"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/router"
	"github.com/awslabs/ferret-scan/v2/internal/validators"
)

// Tests for the functions of this package that no earlier test executed
// (#1092, second pass).

// GetSupportedPreprocessors is part of validators.PreprocessorAwareValidator;
// the dual-path bridge holds the validator through that interface.
func TestGetSupportedPreprocessorsListsTheFiveRegisteredTypes(t *testing.T) {
	var v validators.PreprocessorAwareValidator = NewValidator()

	got := v.GetSupportedPreprocessors()
	sort.Strings(got)
	want := []string{
		PreprocessorTypeAudioMetadata,
		PreprocessorTypeDocumentMetadata,
		PreprocessorTypeImageMetadata,
		PreprocessorTypeOfficeMetadata,
		PreprocessorTypeVideoMetadata,
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("GetSupportedPreprocessors = %v, want %v", got, want)
	}

	// The two text types are routed to the document validators, not here.
	for _, absent := range []string{PreprocessorTypePlainText, PreprocessorTypeDocumentText} {
		for _, g := range got {
			if g == absent {
				t.Errorf("%q must not be a supported metadata preprocessor", absent)
			}
		}
	}
}

func TestSetPreprocessorValidationRulesConvertsAndRegisters(t *testing.T) {
	v := NewValidator()

	v.SetPreprocessorValidationRules(map[string]validators.ValidationRule{
		// A type the validator did not know: it becomes supported.
		"scanner_metadata": {
			SensitiveFields:  []string{"operator"},
			ConfidenceBoosts: map[string]float64{"operator": 0.25},
			PatternOverrides: map[string]string{
				"operator": `^[A-Z]{2}\d{4}$`,
				"broken":   `([unclosed`, // RE2 rejects it: dropped, not fatal
			},
		},
		// A type it knew: the rule is replaced wholesale.
		PreprocessorTypeVideoMetadata: {SensitiveFields: []string{"director"}},
	})

	got := v.GetSupportedPreprocessors()
	sort.Strings(got)
	want := []string{
		PreprocessorTypeAudioMetadata, PreprocessorTypeDocumentMetadata, PreprocessorTypeImageMetadata,
		PreprocessorTypeOfficeMetadata, "scanner_metadata", PreprocessorTypeVideoMetadata,
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after registering scanner_metadata: supported = %v, want %v", got, want)
	}

	rule := v.validationRules["scanner_metadata"]
	if !reflect.DeepEqual(rule.SensitiveFields, []string{"operator"}) {
		t.Errorf("SensitiveFields = %v, want [operator]", rule.SensitiveFields)
	}
	if rule.ConfidenceBoosts["operator"] != 0.25 {
		t.Errorf("ConfidenceBoosts[operator] = %v, want 0.25", rule.ConfidenceBoosts["operator"])
	}
	re := rule.PatternOverrides["operator"]
	if re == nil || !re.MatchString("AB1234") || re.MatchString("ab1234") {
		t.Errorf("PatternOverrides[operator] = %v, want the compiled ^[A-Z]{2}\\d{4}$", re)
	}
	if _, kept := rule.PatternOverrides["broken"]; kept {
		t.Error("a pattern that does not compile must be dropped")
	}

	video := v.validationRules[PreprocessorTypeVideoMetadata]
	if !reflect.DeepEqual(video.SensitiveFields, []string{"director"}) || len(video.PatternOverrides) != 0 {
		t.Errorf("video rule = %+v, want only the replacement SensitiveFields [director]", video)
	}

	// The registered rule is the one ValidateMetadataContent now uses.
	matches, err := v.ValidateMetadataContent(router.MetadataContent{
		Content:          "Operator: Quentin Tester\nResolution: 600dpi",
		PreprocessorType: "scanner_metadata",
		PreprocessorName: "Scanner",
		SourceFile:       "scan.tiff",
	})
	if err != nil {
		t.Fatalf("ValidateMetadataContent: %v", err)
	}
	if len(matches) != 1 || matches[0].Text != "Quentin Tester" {
		t.Fatalf("matches = %+v, want one match on the operator value only", matches)
	}
	if matches[0].Metadata["source_preprocessor"] != "scanner_metadata" {
		t.Errorf("source_preprocessor = %v, want scanner_metadata", matches[0].Metadata["source_preprocessor"])
	}
}

// determineImageMetadataType is the image branch of determineMatchType: a line
// that no field-name rule claimed is classified by what it says. The order of
// the rules decides lines that match two of them.
func TestDetermineImageMetadataType(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		line string
		want string
	}{
		{"Processing: Adobe Photoshop 25.1", "IMAGE_SOFTWARE"},
		{"Processing: Photoshop CC", "IMAGE_SOFTWARE"},
		{"Editor: GIMP 2.10", "IMAGE_SOFTWARE"},
		{"Tool: Lightroom Classic", "IMAGE_SOFTWARE"},
		{"Lens: EF 24-70mm f/2.8", "IMAGE_CAMERA_INFO"},
		{"Aperture: f/2.8", "IMAGE_CAMERA_INFO"},
		{"ColorSpace: sRGB", "IMAGE_TECHNICAL_INFO"},
		{"Colorspace: Uncalibrated", "IMAGE_TECHNICAL_INFO"},
		{"Resolution: 300 dpi", "IMAGE_TECHNICAL_INFO"},
		{"Copyright: Example Studio", "IMAGE_COPYRIGHT"},
		{"UsageTerms: editorial only", "IMAGE_COPYRIGHT"},
		{"City: Springfield", "IMAGE_LOCATION"},
		{"Country: Freedonia", "IMAGE_LOCATION"},
		{"Keywords: harbour, sunrise", "IMAGE_KEYWORDS"},
		{"Subject: boats", "IMAGE_KEYWORDS"},
		{"DateTimeOriginal: 2024:05:01 10:00:00", "IMAGE_TIMESTAMP"},
		{"Created: yesterday", "IMAGE_TIMESTAMP"},
		{"Orientation: top-left", "IMAGE_METADATA"},
		{"", "IMAGE_METADATA"},
		// Case does not matter.
		{"PROCESSING: GIMP", "IMAGE_SOFTWARE"},
		// Two rules match: the earlier one in the function wins.
		{"Software: Photoshop, Camera: Canon", "IMAGE_SOFTWARE"},
		{"Camera color profile", "IMAGE_CAMERA_INFO"},
		{"Copyright date", "IMAGE_COPYRIGHT"},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			if got := v.determineImageMetadataType(tc.line); got != tc.want {
				t.Errorf("determineImageMetadataType(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

// determineMatchType hands an image line that no name rule claimed to
// determineImageMetadataType, and gives the other preprocessors a fixed type.
func TestDetermineMatchTypeImageFallbackByPreprocessor(t *testing.T) {
	v := NewValidator()
	const line = "Processing: Adobe Photoshop"
	cases := map[string]string{
		PreprocessorTypeImageMetadata:    "IMAGE_SOFTWARE",
		PreprocessorTypeDocumentMetadata: "DOCUMENT_METADATA",
		PreprocessorTypeAudioMetadata:    "AUDIO_METADATA",
		PreprocessorTypeVideoMetadata:    "VIDEO_METADATA",
		"something_else":                 "METADATA",
	}
	for pp, want := range cases {
		if got := v.determineMatchType(line, pp); got != want {
			t.Errorf("determineMatchType(%q, %q) = %q, want %q", line, pp, got, want)
		}
	}
}

// getGPSDetectionReason words the reason carried in a GPS finding's
// "detection_reason" metadata. Each rule is checked in order.
func TestGetGPSDetectionReason(t *testing.T) {
	v := NewValidator()
	cases := []struct {
		line string
		want string
	}{
		{"GPSLatitude: 37.7749", "GPS latitude coordinate detected"},
		{"GPSLongitude: -122.4194", "GPS longitude coordinate detected"},
		{"GPSAltitude: 12.5 m", "GPS altitude coordinate detected"},
		{"xyz: +37.7749-122.4194/", "Video GPS coordinates in xyz format detected"},
		{"Coordinates: 37.7749, -122.4194", "Coordinate data detected"},
		{"Latitude: 37.7749", "Latitude/longitude data detected"},
		{"Longitude: -122.4194", "Latitude/longitude data detected"},
		{"GPSDateStamp: 2024:05:01", "GPS-related data detected"},
		{"GPSCoordinate: 37.7749", "GPS-related data detected"},
		{"", "GPS-related data detected"},
		{"GPSLATITUDE: 1.0", "GPS latitude coordinate detected"},
		// "gpslatitude" is checked before "coordinates".
		{"GPSLatitude coordinates", "GPS latitude coordinate detected"},
	}
	for _, tc := range cases {
		if got := v.getGPSDetectionReason(tc.line); got != tc.want {
			t.Errorf("getGPSDetectionReason(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// A GPS field that is not a coordinate component (altitude) is reported on its
// own, with the reason getGPSDetectionReason words.
func TestGPSAltitudeFindingCarriesDetectionReason(t *testing.T) {
	v := NewValidator()
	matches, err := v.ValidateContent("--- image_metadata ---\nGPSAltitude: 120.5 m\n", "/test/photo.jpg")
	if err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}
	var gps []int
	for i, m := range matches {
		if m.Type == "GPS" {
			gps = append(gps, i)
		}
	}
	if len(gps) != 1 {
		t.Fatalf("got %d GPS findings in %+v, want 1", len(gps), matches)
	}
	m := matches[gps[0]]
	if m.Metadata["detection_reason"] != "GPS altitude coordinate detected" {
		t.Errorf("detection_reason = %v, want the altitude wording", m.Metadata["detection_reason"])
	}
	if m.Metadata["gps_field_name"] != "gpsaltitude" || m.Text != "GPSAltitude: 120.5 m" {
		t.Errorf("gps_field_name = %v, text = %q; want gpsaltitude and the whole line", m.Metadata["gps_field_name"], m.Text)
	}
}
