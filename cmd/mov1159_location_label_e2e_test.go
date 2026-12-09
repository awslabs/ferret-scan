// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #1159 end to end, on the real binary: a .mov that carries its location in the Apple key
// com.apple.quicktime.location.ISO6709 reports ONE GPS finding, the coordinate, whatever the size and
// box order of the file. On main two of the four layouts also reported the extractor's own label
// "Apple QuickTime Location" as a second GPS finding at 100.

const mov1159E2ELabel = "Apple QuickTime Location"

func mov1159E2EBox(typ string, payload ...[]byte) []byte {
	body := bytes.Join(payload, nil)
	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(8+len(body))) //nolint:gosec // bounded test sizes
	copy(out[4:8], typ)
	return append(out, body...)
}

func mov1159E2EKeyTable() []byte {
	names := []string{"com.apple.quicktime.location.ISO6709", "com.apple.quicktime.make", "encoder"}
	payload := make([]byte, 8)
	binary.BigEndian.PutUint32(payload[4:8], uint32(len(names))) //nolint:gosec // three entries
	for _, n := range names {
		e := make([]byte, 8, 8+len(n))
		binary.BigEndian.PutUint32(e[0:4], uint32(8+len(n))) //nolint:gosec // short names
		copy(e[4:8], "mdta")
		payload = append(payload, append(e, n...)...)
	}
	return mov1159E2EBox("keys", payload)
}

func mov1159E2EItem(index uint32, value string) []byte {
	data := mov1159E2EBox("data", []byte{0, 0, 0, 1, 0, 0, 0, 0}, []byte(value))
	item := make([]byte, 8)
	binary.BigEndian.PutUint32(item[0:4], uint32(8+len(data))) //nolint:gosec // short items
	binary.BigEndian.PutUint32(item[4:8], index)
	return append(item, data...)
}

func mov1159E2EMoov(qtMeta bool) []byte {
	hdlr := mov1159E2EBox("hdlr", make([]byte, 8), []byte("mdta"), make([]byte, 13))
	ilst := mov1159E2EBox("ilst",
		mov1159E2EItem(1, "+47.6205-122.3493+056.000/"),
		mov1159E2EItem(2, "Apple"),
		mov1159E2EItem(3, "Lavf63.1.102"))
	if qtMeta {
		return mov1159E2EBox("moov", mov1159E2EBox("meta", hdlr, mov1159E2EKeyTable(), ilst))
	}
	return mov1159E2EBox("moov", mov1159E2EBox("udta",
		mov1159E2EBox("meta", []byte{0, 0, 0, 0}, hdlr, mov1159E2EKeyTable(), ilst)))
}

// mov1159E2EWrite writes ftyp, mdat of the given size and moov, in the given order. Printable filler
// keeps the scrape's text gate open; sparse leaves a hole (the 10 MB case costs no memory or blocks).
func mov1159E2EWrite(t *testing.T, path string, mdat int64, sparse, moovFirst, qtMeta bool) {
	t.Helper()
	moov := mov1159E2EMoov(qtMeta)
	head := mov1159E2EBox("ftyp", []byte("qt  \x00\x00\x00\x00qt  "))
	if moovFirst {
		head = append(head, moov...)
	}
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(8+mdat)) //nolint:gosec // bounded test sizes
	copy(hdr[4:8], "mdat")
	head = append(head, hdr...)

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	if _, err := f.Write(head); err != nil {
		t.Fatal(err)
	}
	end := int64(len(head)) + mdat
	if sparse {
		if err := f.Truncate(end); err != nil {
			t.Fatal(err)
		}
	} else if _, err := f.Write(bytes.Repeat([]byte("abcdefgh "), int(mdat)/9+1)[:mdat]); err != nil {
		t.Fatal(err)
	}
	if !moovFirst {
		if _, err := f.WriteAt(moov, end); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMov1159OneLocationFindingAndNoLabelEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	bin := buildForExitTest(t)
	dir := t.TempDir()
	env := isolatedEnv(t, dir)

	for _, tc := range []struct {
		name      string
		mdat      int64
		sparse    bool
		moovFirst bool
	}{
		{"small, moov after mdat", 512, false, false},
		{"570KB, moov after mdat", 570_000, false, false},
		{"570KB, moov before mdat", 570_000, false, true},
		{"10MB, moov after mdat, past the first 5MB", 10 << 20, true, false},
	} {
		for _, qt := range []bool{false, true} {
			layout := "udta/meta"
			if qt {
				layout = "moov/meta"
			}
			t.Run(tc.name+" "+layout, func(t *testing.T) {
				path := filepath.Join(dir, strings.NewReplacer(" ", "_", ",", "", "/", "-").Replace(tc.name+layout)+".mov")
				mov1159E2EWrite(t, path, tc.mdat, tc.sparse, tc.moovFirst, qt)

				r := runCLI(t, bin, dir, env, "", "--file", path, "--config", os.DevNull, "--format", "json",
					"--confidence", "all", "--show-match", "--limit", "0", "--quiet")
				var out struct {
					Results  []struct{ Type, Text string } `json:"results"`
					Findings []struct{ Type, Text string } `json:"findings"`
				}
				if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
					t.Fatalf("json: %v\nstdout: %s\nstderr: %s", err, r.stdout, r.stderr)
				}
				findings := out.Results
				if len(findings) == 0 {
					findings = out.Findings
				}

				gps := 0
				for _, f := range findings {
					if f.Type == "GPS" {
						gps++
						if !strings.Contains(f.Text, "47.620500, -122.349300") {
							t.Errorf("GPS finding is not the coordinate: %q", f.Text)
						}
					}
					if strings.Contains(f.Text, mov1159E2ELabel) {
						t.Errorf("a %s finding reports the extractor's own label: %q", f.Type, f.Text)
					}
				}
				if gps != 1 {
					t.Errorf("GPS findings = %d, want exactly 1 (all findings: %+v)", gps, findings)
				}
			})
		}
	}
}
