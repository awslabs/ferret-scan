// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/pkg/scan"
)

// #1158: EXIF in a HEIC photo (the iPhone's default format) was never read, because .heic was an
// unsupported type. These tests run the built binary, because the defect was in the gate and the
// routing around the reader and a test of the reader alone passes with the wiring wrong.

// heif1158TIFFHex is a big-endian TIFF block with Make "Apple", Model "iPhone 16 Pro", a DateTime and
// the GPS IFD the issue writes (47 37' 13.80" N, 122 20' 57.48" W, 56 m above sea level). The same
// bytes are what Pillow writes for the issue's reproduction; `exiv2 -pa` lists the six GPSInfo tags.
const heif1158TIFFHex = "4d4d002a000000080004010f0002000000060000003e011000020000000e00000044013200020000001400000052882500040000000100000066000000004170" +
	"706c65006950686f6e652031362050726f00323032363a31323a30352031343a30333a313100000600010002000000024e0000000002000500000003000000b4" +
	"0003000200000002570000000004000500000003000000cc0005000100000001000000000006000500000001000000e4000000000000002f00000001000000250000000100000564000000640000007a00000001000000140000000100001674" +
	"00000064000002300000000a"

func heif1158Box(typ string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := binary.BigEndian.AppendUint32(nil, uint32(8+len(body)))
	return append(append(out, typ...), body...)
}

// heif1158HEIC is ftyp, meta (iinf with one Exif item, iloc version 0 with one extent) and mdat.
func heif1158HEIC(t *testing.T) []byte {
	t.Helper()
	tiff, err := hex.DecodeString(heif1158TIFFHex)
	if err != nil {
		t.Fatal(err)
	}
	payload := append(append(binary.BigEndian.AppendUint32(nil, 6), "Exif\x00\x00"...), tiff...)
	u16 := func(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
	u32 := func(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
	full := func(typ string, parts ...[]byte) []byte {
		return heif1158Box(typ, append([][]byte{{0, 0, 0, 0}}, parts...)...)
	}
	ftyp := heif1158Box("ftyp", []byte("heic"), u32(0), []byte("mif1"), []byte("heic"))
	build := func(at int) []byte {
		infe := heif1158Box("infe", []byte{2, 0, 0, 0}, u16(1), u16(0), []byte("Exif"), []byte{0})
		iinf := full("iinf", u16(1), infe)
		iloc := full("iloc", []byte{0x44, 0x00}, u16(1), u16(1), u16(0), u16(1), u32(at), u32(len(payload)))
		return full("meta", iinf, iloc)
	}
	at := len(ftyp) + len(build(0)) + 8
	return append(append(append([]byte{}, ftyp...), build(at)...), heif1158Box("mdat", payload)...)
}

func heif1158JPEG(t *testing.T) []byte {
	t.Helper()
	tiff, err := hex.DecodeString(heif1158TIFFHex)
	if err != nil {
		t.Fatal(err)
	}
	app1 := append([]byte("Exif\x00\x00"), tiff...)
	out := append([]byte{0xFF, 0xD8, 0xFF, 0xE1}, binary.BigEndian.AppendUint16(nil, uint16(len(app1)+2))...)
	return append(append(out, app1...), 0xFF, 0xD9)
}

func heif1158Run(t *testing.T, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"--config", os.DevNull}, args...)...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running the scanner: %v", err)
	}
	return o.String(), e.String(), code
}

type heif1158Doc struct {
	Stats struct {
		Processed    int            `json:"files_processed"`
		Skipped      int            `json:"files_skipped"`
		SkippedTypes map[string]int `json:"skipped_types"`
		NotRedacted  int            `json:"files_not_redacted"`
	} `json:"stats"`
	Results []struct {
		Type       string  `json:"type"`
		Confidence float64 `json:"confidence"`
		Text       string  `json:"text"`
	} `json:"results"`
	Unredacted []struct {
		Cause string `json:"cause"`
	} `json:"unredacted"`
}

func heif1158Scan(t *testing.T, bin string, args ...string) heif1158Doc {
	t.Helper()
	out, _, _ := heif1158Run(t, bin, append([]string{"--format", "json", "--confidence", "all",
		"--show-match", "--limit", "0", "--quiet"}, args...)...)
	var d heif1158Doc
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("parsing %q: %v", out, err)
	}
	return d
}

// The issue's two-command table: the same EXIF block saved as .jpg and as .heic gives the same GPS
// finding, and the HEIC is processed, not skipped.
func TestHEIF1158_JPEGAndHEICReportTheSameGPS(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	jpg := filepath.Join(dir, "gps.jpg")
	heic := filepath.Join(dir, "gps.heic")
	if err := os.WriteFile(jpg, heif1158JPEG(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(heic, heif1158HEIC(t), 0o600); err != nil {
		t.Fatal(err)
	}
	j, h := heif1158Scan(t, bin, "--file", jpg), heif1158Scan(t, bin, "--file", heic)
	if len(j.Results) != 1 || j.Results[0].Type != "GPS" {
		t.Fatalf("the JPEG control reported %+v", j.Results)
	}
	if h.Stats.Processed != 1 || h.Stats.Skipped != 0 || len(h.Stats.SkippedTypes) != 0 {
		t.Errorf("the HEIC was not processed: %+v", h.Stats)
	}
	if len(h.Results) != 1 || h.Results[0] != j.Results[0] {
		t.Errorf("HEIC %+v, JPEG %+v", h.Results, j.Results)
	}
	if want := "47.620500, -122.349300, 56.00 meters Above Sea Level"; h.Results[0].Text != want {
		t.Errorf("text %q, want %q", h.Results[0].Text, want)
	}
	if ok, why := scan.CanProcessFile(heic); !ok {
		t.Errorf("pkg/scan.CanProcessFile(a .heic file) = false: %s", why)
	}
}

// The default text format, stdout and stderr redirected: the finding is printed, and no "skipped"
// line. A directory of only HEIC files no longer reads as a clean scan.
func TestHEIF1158_TextOutput(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gps.heic"), heif1158HEIC(t), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := heif1158Run(t, bin, "--file", dir, "--recursive", "--fail-on-incomplete")
	if !strings.Contains(out, "GPS") || strings.Contains(out, "skipped") || strings.Contains(out, "No matches found") {
		t.Errorf("stdout:\n%s", out)
	}
	if strings.Contains(errOut, "unsupported") || code != 0 {
		t.Errorf("exit %d, stderr:\n%s", code, errOut)
	}
}

// No redactor is registered for these types and none is added (the image redactor's declared types
// are pinned elsewhere). Redaction therefore refuses: no copy is written, and the value is reported
// as left in cleartext with the no-redactor cause, in text and in json, and --fail-on-incomplete
// exits 3.
func TestHEIF1158_RedactionRefusesAndSaysSo(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	heic := filepath.Join(dir, "gps.heic")
	if err := os.WriteFile(heic, heif1158HEIC(t), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "redacted")
			out, errOut, code := heif1158Run(t, bin, "--file", heic, "--enable-redaction",
				"--redaction-output-dir", outDir, "--format", format, "--fail-on-incomplete", "--quiet")
			if code != 3 {
				t.Errorf("exit %d, want 3", code)
			}
			if entries, _ := os.ReadDir(outDir); len(entries) != 0 {
				t.Errorf("a redacted copy was written: %v", entries)
			}
			if !strings.Contains(out+errOut, "no redactor") {
				t.Errorf("the cause is not named:\nstdout:\n%s\nstderr:\n%s", out, errOut)
			}
			if format == "text" && !strings.Contains(out, "VALUES LEFT IN CLEARTEXT") {
				t.Errorf("text output does not say the value was left in cleartext:\n%s", out)
			}
			if format == "json" {
				var d heif1158Doc
				if err := json.Unmarshal([]byte(out), &d); err != nil {
					t.Fatal(err)
				}
				if d.Stats.NotRedacted != 1 || len(d.Unredacted) != 1 || d.Unredacted[0].Cause != "no redactor for this file type" {
					t.Errorf("json: %+v", d)
				}
			}
		})
	}
}

// A HEIC whose meta box is cut short was NOT fully examined. That is disclosed as coverage cut short
// (not "no body text"), names an offset and no value, and --fail-on-incomplete exits 3. The wording
// is pinned here, not in the shared producer table.
func TestHEIF1158_TruncatedMetaIsDisclosed(t *testing.T) {
	bin := buildScanner(t)
	dir := t.TempDir()
	cut := filepath.Join(dir, "cut.heic")
	if err := os.WriteFile(cut, heif1158HEIC(t)[:60], 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := heif1158Run(t, bin, "--file", cut, "--fail-on-incomplete")
	if code != 3 {
		t.Errorf("exit %d, want 3\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	const want = "image metadata may be incomplete: the meta box at offset 24 declares more bytes than the file holds"
	if !strings.Contains(out+errOut, want) || !strings.Contains(out+errOut, "coverage cut short") {
		t.Errorf("disclosure not as pinned:\nstdout:\n%s\nstderr:\n%s", out, errOut)
	}
	if strings.Contains(want, "cut.heic") {
		t.Error("the warning must not carry a file name")
	}
}

// Every warning this producer can raise lands in the "coverage cut short" bucket. The strings are the
// real wording of heif.go's warnings, one per branch family.
func TestHEIF1158_WarningsLandInCutShort(t *testing.T) {
	for _, reason := range []string{
		"image metadata may be incomplete: the meta box at offset 24 declares more bytes than the file holds",
		"image metadata may be incomplete: the meta box is 5000000 bytes and only the first 4194304 were parsed",
		"image metadata may be incomplete: the Exif item's TIFF header offset lies outside the item",
		"image metadata may be incomplete: the Exif item could not be decoded",
		"image metadata may be incomplete: the Exif item's IFD structure loops, runs past the item or declares more values than it holds",
		"image metadata may be incomplete: the Exif item lies past the end of the file",
		"image metadata may be incomplete: the iinf box declares 51 items but holds 18",
		"image metadata may be incomplete: the Exif item has length zero",
		"image metadata may be incomplete: the Exif item uses construction method 2, which is not read",
		"image metadata may be incomplete: the iinf box holds more than 4096 items and only the first were read",
		"image metadata may be incomplete: an XMP item contributed only its first 4096 values or 2097152 bytes",
	} {
		if got := classifyExtractionWarning(reason); got != causeCutShort {
			t.Errorf("%q classified as %v, want cut short", reason, got)
		}
	}
}
