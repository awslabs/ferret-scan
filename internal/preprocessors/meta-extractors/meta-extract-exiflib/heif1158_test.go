// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractexiflib

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awslabs/ferret-scan/v2/internal/xmpmeta"
)

// #1158: EXIF and XMP inside a HEIF container (HEIC, HEIF, AVIF) were never read. The Exif block is an
// ITEM: meta/iinf lists it, meta/iloc says where it is, and the payload is a 4-byte offset to the
// TIFF header followed by the same TIFF stream a JPEG carries in APP1.

func heif1158Write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// heif1158Stable drops the two filesystem tags that differ between any two files.
func heif1158Stable(tags map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range tags {
		if k != "FileSize" && k != "FileModTime" {
			out[k] = v
		}
	}
	return out
}

// The headline: one TIFF block, saved as a JPEG and as a HEIC, gives the same tags and the same GPS
// text. This is the issue's two-command table at the extractor level.
func TestHEIF1158_SameTagsAsJPEG(t *testing.T) {
	tiff := heif1158TIFF()
	jpg, err := ExtractExif(heif1158Write(t, "gps.jpg", heif1158JPEG(tiff)))
	if err != nil {
		t.Fatalf("JPEG: %v", err)
	}
	heic, err := ExtractExif(heif1158Write(t, "gps.heic", heif1158GPS(nil)))
	if err != nil {
		t.Fatalf("HEIC: %v", err)
	}
	if heic.ExtractionWarning != "" {
		t.Errorf("a well-formed HEIC was disclosed as not fully examined: %q", heic.ExtractionWarning)
	}
	want, got := heif1158Stable(jpg.Tags), heif1158Stable(heic.Tags)
	if len(want) < 8 {
		t.Fatalf("the JPEG produced only %d tags, so the comparison is vacuous: %v", len(want), want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("tag %s: JPEG %q, HEIC %q", k, v, got[k])
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("tag %s is only on the HEIC side (%q)", k, got[k])
		}
	}
	if got["GPSLatitudeDecimal"] != "47.620500" || got["GPSLongitudeDecimal"] != "-122.349300" ||
		got["GPSAltitude"] != "56.00 meters Above Sea Level" {
		t.Errorf("GPS = %q %q %q", got["GPSLatitudeDecimal"], got["GPSLongitudeDecimal"], got["GPSAltitude"])
	}
}

// Every layout the specification allows for the same item reads the same block.
func TestHEIF1158_Layouts(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*heif1158Opts)
	}{
		{"iloc v0", nil},
		{"iloc v1", func(o *heif1158Opts) { o.ilocVersion = 1 }},
		{"iloc v2, infe v3 (32-bit item ids)", func(o *heif1158Opts) { o.ilocVersion, o.infeVersion = 2, 3 }},
		{"iloc v1 with a base offset", func(o *heif1158Opts) { o.ilocVersion, o.baseOffsets = 1, true }},
		{"construction method 1 (idat)", func(o *heif1158Opts) {
			o.ilocVersion = 1
			o.items[1].method = 1
		}},
		{"two extents", func(o *heif1158Opts) { o.items[1].extents = 2 }},
		{"two extents in idat, iloc v2", func(o *heif1158Opts) {
			o.ilocVersion = 2
			o.items[1].method, o.items[1].extents = 1, 2
		}},
		{"major brand garbage, compatible brand heic", func(o *heif1158Opts) {
			o.major, o.compat = []string{"zzzz"}, []string{"heic"}
		}},
		{"avif", func(o *heif1158Opts) { o.major, o.compat = []string{"avif"}, []string{"mif1", "miaf"} }},
		{"mif1 only", func(o *heif1158Opts) { o.major, o.compat = []string{"mif1"}, nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := ExtractExif(heif1158Write(t, "p.bin", heif1158GPS(tc.mut)))
			if err != nil {
				t.Fatal(err)
			}
			if d.Tags["GPSLatitudeDecimal"] != "47.620500" || strings.Trim(d.Tags["Make"], `"`) != "Apple" {
				t.Errorf("not read: GPS %q Make %q tags=%v", d.Tags["GPSLatitudeDecimal"], d.Tags["Make"], d.Tags)
			}
			if d.ExtractionWarning != "" {
				t.Errorf("disclosed as incomplete: %q", d.ExtractionWarning)
			}
		})
	}
}

// Dispatch is on the bytes, not the extension. A HEIC saved as .jpg is read; a JPEG saved as .heic is
// read as a JPEG; a file with a non-HEIF ftyp is not read as HEIF.
func TestHEIF1158_DispatchIsOnTheSignature(t *testing.T) {
	d, err := ExtractExif(heif1158Write(t, "photo.jpg", heif1158GPS(nil)))
	if err != nil || d.Tags["GPSLatitudeDecimal"] != "47.620500" {
		t.Errorf("a HEIC named .jpg: err=%v tags=%v", err, d)
	}
	d, err = ExtractExif(heif1158Write(t, "photo.heic", heif1158JPEG(heif1158TIFF())))
	if err != nil || d.Tags["GPSLatitudeDecimal"] != "47.620500" {
		t.Errorf("a JPEG named .heic: err=%v tags=%v", err, d)
	}
	mp4 := heif1158GPS(func(o *heif1158Opts) { o.major, o.compat = []string{"isom"}, []string{"mp41"} })
	if IsHEIF(mp4) {
		t.Error("an isom/mp41 file was taken for HEIF")
	}
	for _, b := range [][]byte{nil, []byte("ftyp"), make([]byte, 40), []byte("\x00\x00\x00\x10ftypheic")} {
		if IsHEIF(b) && len(b) < 16 {
			t.Errorf("IsHEIF(%q) is true for a header too short to hold a brand", b)
		}
	}
	short := []byte("\x00\x00\x00\x10ftypheic\x00\x00\x00\x00")
	if !IsHEIF(short) {
		t.Error("a bare 16-byte ftyp naming heic as its major brand was refused")
	}
}

const heif1158XMPAttr = `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>` +
	`<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">` +
	`<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/" ` +
	`xmp:CreatorTool="Photo Editor 4.2"><dc:creator>Jane Roe</dc:creator></rdf:Description>` +
	`</rdf:RDF></x:xmpmeta><?xpacket end="w"?>`

// An XMP item is a `mime` item with content type application/rdf+xml. Its values are surfaced under the
// labels the JPEG path gives XMP (XMP_CreatorTool, XMP_Creator), which #1143's provenance cap keys on.
func TestHEIF1158_XMPItem(t *testing.T) {
	b := heif1158GPS(func(o *heif1158Opts) {
		o.items = append(o.items, heif1158Item{id: 3, typ: "mime", contentType: "application/rdf+xml",
			payload: []byte(heif1158XMPAttr), extents: 1})
	})
	d, err := ExtractExif(heif1158Write(t, "x.heic", b))
	if err != nil {
		t.Fatal(err)
	}
	if d.Tags["XMP_CreatorTool"] != "Photo Editor 4.2" || d.Tags["XMP_Creator"] != "Jane Roe" {
		t.Errorf("XMP not surfaced: %v", d.Tags)
	}
	if d.Tags["GPSLatitudeDecimal"] == "" {
		t.Error("the Exif item next to the XMP item was lost")
	}

	// XMP with no Exif item still yields a result rather than the no-EXIF error.
	only := heif1158GPS(func(o *heif1158Opts) {
		o.items = []heif1158Item{{id: 3, typ: "mime", contentType: "application/rdf+xml",
			payload: []byte(heif1158XMPAttr), extents: 1}}
	})
	d, err = ExtractExif(heif1158Write(t, "y.heic", only))
	if err != nil || d.Tags["XMP_CreatorTool"] != "Photo Editor 4.2" {
		t.Errorf("XMP-only HEIC: err=%v tags=%v", err, d)
	}

	// A mime item of another content type is not XMP.
	other := heif1158GPS(func(o *heif1158Opts) {
		o.items = []heif1158Item{{id: 3, typ: "mime", contentType: "image/jpeg",
			payload: []byte(heif1158XMPAttr), extents: 1}}
	})
	if _, err := ExtractExif(heif1158Write(t, "z.heic", other)); err == nil {
		t.Error("a mime item that is not application/rdf+xml was read as XMP")
	}
}

// A HEIF file with no Exif and no XMP item is FULLY examined: no tags, no note, no warning.
func TestHEIF1158_NoExifNoXMPIsCleanAndSilent(t *testing.T) {
	b := heif1158GPS(func(o *heif1158Opts) { o.items = o.items[:1] })
	h := readHEIFItems(bytes.NewReader(b), int64(len(b)))
	if h.warning != "" || h.exif != nil || len(h.xmp) != 0 {
		t.Errorf("warning=%q exif=%d xmp=%d", h.warning, len(h.exif), len(h.xmp))
	}
	// A file with no meta box at all (just ftyp and mdat) is equally complete.
	bare := append(heif1158Box("ftyp", []byte("heic"), heif1158U32(0)), heif1158Box("mdat", []byte("pixels"))...)
	h = readHEIFItems(bytes.NewReader(bare), int64(len(bare)))
	if h.warning != "" {
		t.Errorf("no meta box was disclosed: %q", h.warning)
	}
	d, err := ExtractExif(heif1158Write(t, "n.heic", b))
	if err == nil || !strings.Contains(err.Error(), "no EXIF data found") {
		t.Errorf("want the existing no-EXIF result, got %v / %v", d, err)
	}
}

// Everything the reader cannot follow is disclosed, with a payload-free sentence, and none of it panics
// or reads past a cap.
func TestHEIF1158_BoundsAreDisclosed(t *testing.T) {
	good := heif1158GPS(nil)
	metaAt := bytes.Index(good, []byte("meta")) - 4
	iinfAt := bytes.Index(good, []byte("iinf")) - 4
	ilocAt := bytes.Index(good, []byte("iloc")) - 4
	put32 := func(b []byte, at int, v uint32) []byte {
		c := append([]byte{}, b...)
		binary.BigEndian.PutUint32(c[at:], v)
		return c
	}
	cases := []struct {
		name string
		file []byte
		want string // fragment of the warning
	}{
		{"extent past the end of the file", good[:len(good)-30], "past the end of the file"},
		{"meta declares more than the file holds", put32(good[:metaAt+40], metaAt, 1<<20), "meta box"},
		{"file ends inside meta", good[:metaAt+20], ""},
		{"first box over the file, no meta before it", put32(good, 0, 1<<30), "no meta box precedes it"},
		{"box smaller than its header", put32(good, metaAt, 3), "smaller than its own header"},
		{"item length zero", heif1158GPS(func(o *heif1158Opts) { o.items[1].payload = nil }), "length zero"},
		{"zero extents", heif1158GPS(func(o *heif1158Opts) { o.items[1].extents = 0 }), "no extents"},
		{"TIFF header offset past the payload", heif1158GPS(func(o *heif1158Opts) {
			p := append([]byte{}, o.items[1].payload...)
			binary.BigEndian.PutUint32(p, 50331660) // the corpus file's value
			o.items[1].payload = p
		}), "TIFF header offset"},
		{"Exif payload too short to hold its offset", heif1158GPS(func(o *heif1158Opts) {
			o.items[1].payload = []byte{0, 0}
		}), "too short"},
		{"Exif payload is not a TIFF block", heif1158GPS(func(o *heif1158Opts) {
			o.items[1].payload = heif1158ExifPayload([]byte("this is not a tiff block at all"))
		}), "could not be decoded"},
		{"two IFDs that point at each other", heif1158GPS(func(o *heif1158Opts) {
			// II, IFD at 8 with no entries pointing at 14, IFD at 14 pointing back at 8: the decoder
			// loops forever on this, so it must never reach it.
			o.items[1].payload = heif1158ExifPayload([]byte{'I', 'I', 42, 0, 8, 0, 0, 0, 0, 0, 14, 0, 0, 0, 0, 0, 8, 0, 0, 0})
		}), "loops"},
		{"a field count that wraps the decoder's 32-bit length", heif1158GPS(func(o *heif1158Opts) {
			// MM, one IFD with one RATIONAL field of count 0x20000001: 8 x count wraps to 8 in 32 bits,
			// and the decoder would then allocate 0x20000001 values.
			o.items[1].payload = heif1158ExifPayload([]byte{'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1,
				0x01, 0x1A, 0, 5, 0x20, 0, 0, 1, 0, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1})
		}), "declares more values"},
		{"iinf declares more items than it holds", put32(good, iinfAt+12, 0x00640000), "declares"},
		{"iloc field width not 0, 4 or 8", func() []byte {
			c := append([]byte{}, good...)
			c[ilocAt+12] = 0x34
			return c
		}(), "field width"},
		{"iloc version 3", func() []byte {
			c := append([]byte{}, good...)
			c[ilocAt+8] = 3
			return c
		}(), "version 3"},
		{"construction method 2 (item offset)", heif1158GPS(func(o *heif1158Opts) {
			o.ilocVersion = 1
			o.items[1].method = 2
		}), "construction method 2"},
		{"item has no iloc entry", func() []byte {
			c := append([]byte{}, good...)
			binary.BigEndian.PutUint16(c[bytes.Index(c, []byte("Exif"))-4:], 99) // the infe id, not the iloc id
			return c
		}(), "no entry in the iloc box"},
		{"exif item over the cap", heif1158GPS(func(o *heif1158Opts) {
			o.items[1].payload = append(heif1158ExifPayload(heif1158TIFF()), make([]byte, heifMaxExifBytes)...)
		}), "over the"},
		{"more extents than the cap", heif1158GPS(func(o *heif1158Opts) {
			o.items[1].payload = heif1158ExifPayload(heif1158TIFF())
			o.items[1].extents = heifMaxExtents + 1
		}), "extents"},
		{"two Exif items", heif1158GPS(func(o *heif1158Opts) {
			o.items = append(o.items, heif1158Item{id: 3, typ: "Exif", payload: o.items[1].payload, extents: 1})
		}), "only the first was read"},
		{"iinf with more infe entries than the cap", func() []byte {
			return heif1158GPS(func(o *heif1158Opts) {
				for i := 0; i < heifMaxItems+5; i++ {
					o.items = append(o.items, heif1158Item{id: 100 + i, typ: "hvc1", payload: []byte{1}, extents: 1})
				}
			})
		}(), "only the first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := readHEIFItems(bytes.NewReader(tc.file), int64(len(tc.file)))
			if len(h.exif) > heifMaxExifBytes || len(h.xmp) > heifMaxXMPItems {
				t.Errorf("a cap was exceeded: exif=%d xmp=%d", len(h.exif), len(h.xmp))
			}
			// extractHEIF adds the decode-time reasons to the item-walk ones.
			_, warning := extractHEIF(bytes.NewReader(tc.file), int64(len(tc.file)), map[string]string{})
			if warning == "" {
				t.Fatalf("no disclosure for %s", tc.name)
			}
			if !strings.HasPrefix(warning, heifWarnPrefix) || !strings.Contains(warning, tc.want) {
				t.Errorf("warning %q lacks %q", warning, tc.want)
			}
			// Through the extractor: the warning reaches ExifData even when nothing else was found.
			d, err := ExtractExif(heif1158Write(t, "b.heic", tc.file))
			if err != nil || d.ExtractionWarning != warning {
				t.Errorf("ExtractExif: err=%v warning=%q, want %q", err, d.ExtractionWarning, warning)
			}
		})
	}
}

// A box of size 0 (to the end of the file) and a box of size 1 (a 64-bit length) are legal and are not
// disclosed.
func TestHEIF1158_BoxSizeForms(t *testing.T) {
	zero := heif1158GPS(nil)
	binary.BigEndian.PutUint32(zero[bytes.Index(zero, []byte("mdat"))-4:], 0)
	last := heif1158GPS(func(o *heif1158Opts) { o.metaLast = true })
	binary.BigEndian.PutUint32(last[bytes.Index(last, []byte("meta"))-4:], 0)
	for name, b := range map[string][]byte{
		"mdat size 0":                    zero,
		"mdat size 1 + 64-bit length":    heif1158GPS(func(o *heif1158Opts) { o.bigMdat = true }),
		"meta last, size 0 (to the end)": last,
	} {
		d, err := ExtractExif(heif1158Write(t, "s.heic", b))
		if err != nil || d.ExtractionWarning != "" || d.Tags["GPSLatitudeDecimal"] != "47.620500" {
			t.Errorf("%s: err=%v d=%v", name, err, d)
		}
	}
}

// An XMP item over the parser's bound is read up to it and disclosed.
func TestHEIF1158_XMPOverTheBound(t *testing.T) {
	big := []byte(heif1158XMPAttr + strings.Repeat(" ", xmpmeta.MaxPacketBytes))
	b := heif1158GPS(func(o *heif1158Opts) {
		o.items = append(o.items, heif1158Item{id: 3, typ: "mime", contentType: "application/rdf+xml", payload: big, extents: 1})
	})
	h := readHEIFItems(bytes.NewReader(b), int64(len(b)))
	if !strings.Contains(h.warning, "only the first") || len(h.xmp) != 1 || len(h.xmp[0]) != heifMaxXMPBytes {
		t.Errorf("warning=%q xmp=%d", h.warning, len(h.xmp))
	}
}

// The byte scans must not run inside a HEIF container. The image data is HEVC or AV1, in which a
// 2-byte IPTC marker turns up by chance and a long marker is planted here on purpose: the item table
// is the authority, so none of it may become a tag.
func TestHEIF1158_ByteScansAreGatedOff(t *testing.T) {
	planted := []byte("\x1c\x02\x50\x00\x0cPlanted Byline" + heif1158XMPAttr +
		"Photoshop 3.0\x008BIM\xff\xfe\x00\x08COMMENT")
	// Vacuity guard: on the bytes alone the scans DO fire, so the gate is what holds them back.
	probe := map[string]string{}
	extractIPTC(planted, probe)
	extractXMP(planted, probe)
	extractPhotoshopResources(planted, probe)
	if probe["IPTC_Byline"] == "" || probe["XMP_Creator"] == "" || probe["Photoshop_Resources"] == "" {
		t.Fatalf("the planted bytes do not trigger the scans, so this test would prove nothing: %v", probe)
	}
	b := heif1158GPS(func(o *heif1158Opts) {
		o.items = o.items[:1]
		o.filler = append(bytes.Repeat([]byte{0x5A}, 4096), planted...)
	})
	if _, err := ExtractExif(heif1158Write(t, "g.heic", b)); err == nil {
		t.Fatal("a HEIC with no Exif or XMP item produced metadata; a scan over mdat leaked in")
	}
	// Control: the same bytes inside a JPEG-shaped file ARE scanned (only the container decides).
	jpg := append(heif1158JPEG(heif1158TIFF()), planted...)
	d, err := ExtractExif(heif1158Write(t, "g.jpg", jpg))
	if err != nil || d.Tags["IPTC_Byline"] == "" {
		t.Errorf("control: the JPEG path stopped scanning: err=%v tags=%v", err, d)
	}
}

// The corpus' two garbage-brand files and the issue's iloc versions must also survive a hostile mix:
// every prefix of a good file is read without a panic and with every cap respected.
func TestHEIF1158_EveryPrefixIsSafe(t *testing.T) {
	good := heif1158GPS(func(o *heif1158Opts) {
		o.ilocVersion = 1
		o.items[1].extents = 2
		o.items = append(o.items, heif1158Item{id: 3, typ: "mime", contentType: "application/rdf+xml",
			payload: []byte(heif1158XMPAttr), method: 1, extents: 1})
	})
	for n := 0; n <= len(good); n++ {
		h := readHEIFItems(bytes.NewReader(good[:n]), int64(n))
		if len(h.exif) > heifMaxExifBytes || len(h.xmp) > heifMaxXMPItems {
			t.Fatalf("prefix %d exceeded a cap", n)
		}
		if h.warning != "" && !strings.HasPrefix(h.warning, heifWarnPrefix) {
			t.Fatalf("prefix %d: warning %q lacks the prefix", n, h.warning)
		}
	}
}

// An iloc whose field widths are all zero consumes no bytes per extent, so the declared extent count
// alone set the running time before the walk skipped past the cap in one step (the fuzz target stalled
// at 0 executions per second on it). This pins the RESULT, which is the same either way; it does not
// time the walk, because a clock bound is not a stable guard.
func TestHEIF1158_ZeroWidthExtentsAreSkippedNotWalked(t *testing.T) {
	var items []byte
	for id := 1; id <= heifMaxItems; id++ {
		items = append(items, heif1158U16(id)...) // item_id
		items = append(items, 0, 0)               // construction method (version 1)
		items = append(items, 0, 0)               // data_reference_index
		items = append(items, 0xFF, 0xFF)         // extent_count 65535, each extent 0 bytes wide
	}
	body := append([]byte{1, 0, 0, 0, 0x00, 0x00}, heif1158U16(heifMaxItems)...)
	body = append(body, items...)
	var h heifItems
	locs := heifParseIloc(body, map[uint32]bool{1: true}, &h)
	if h.warning != "" || locs[1] == nil || !locs[1].over || len(locs[1].extents) != heifMaxExtents {
		t.Errorf("warning=%q loc=%+v", h.warning, locs[1])
	}
	// The same count with real widths and no bytes behind it is a short box, disclosed.
	short := append([]byte{1, 0, 0, 0, 0x44, 0x00, 0, 1, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF}, make([]byte, 64)...)
	h = heifItems{}
	heifParseIloc(short, map[uint32]bool{1: true}, &h)
	if !strings.Contains(h.warning, "shorter than") {
		t.Errorf("warning=%q", h.warning)
	}
}

// FuzzHEIF1158Items drives the item walk and the decoders behind it. Seeds are the fixtures above.
func FuzzHEIF1158Items(f *testing.F) {
	f.Add(heif1158GPS(nil))
	f.Add(heif1158GPS(func(o *heif1158Opts) { o.ilocVersion = 1; o.items[1].method = 1 }))
	f.Add(heif1158GPS(func(o *heif1158Opts) { o.ilocVersion, o.infeVersion = 2, 3; o.items[1].extents = 2 }))
	f.Add(heif1158GPS(func(o *heif1158Opts) {
		o.items = append(o.items, heif1158Item{id: 3, typ: "mime", contentType: "application/rdf+xml",
			payload: []byte(heif1158XMPAttr), extents: 1})
	}))
	f.Add(heif1158GPS(nil)[:90])
	f.Add(heif1158GPS(func(o *heif1158Opts) {
		o.items[1].payload = heif1158ExifPayload([]byte{'I', 'I', 42, 0, 8, 0, 0, 0, 0, 0, 14, 0, 0, 0, 0, 0, 8, 0, 0, 0})
	}))
	f.Add(heif1158GPS(func(o *heif1158Opts) { o.ilocVersion = 1; o.items[1].extents = 3 }))
	f.Add([]byte("\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic\x00\x00\x00\x08meta"))
	// The four crafted TIFF blocks that made the decoder allocate gigabytes before the guard walked
	// sub-IFD pointers of every integer type, read the entry count signed, and summed value bytes.
	for _, tiff := range [][]byte{heif1158TIFFPtr(3, 1), heif1158TIFFPtr(4, 2), heif1158TIFFCycleInt16(),
		heif1158TIFFAmplify(32767, 600_000)} {
		f.Add(heif1158GPS(func(o *heif1158Opts) { o.items[1].payload = heif1158ExifPayload(tiff) }))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		h := readHEIFItems(bytes.NewReader(b), int64(len(b)))
		if len(h.exif) > heifMaxExifBytes || len(h.xmp) > heifMaxXMPItems {
			t.Fatalf("a cap was exceeded: exif=%d xmp=%d", len(h.exif), len(h.xmp))
		}
		for _, p := range h.xmp {
			if len(p) > heifMaxXMPBytes {
				t.Fatalf("an XMP payload of %d bytes", len(p))
			}
		}
		tags := map[string]string{}
		x, w := extractHEIF(bytes.NewReader(b), int64(len(b)), tags)
		if x != nil {
			x.Walk(&exifWalker{tags: tags})
		}
		if w != "" && !strings.HasPrefix(w, heifWarnPrefix) {
			t.Fatalf("warning %q lacks the prefix", w)
		}
	})
}
