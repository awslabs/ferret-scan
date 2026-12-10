// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package metaextractpdflib

// The #1197 fixtures, for the routing tests of package metaextractpdflib_test, which drive the PDF
// preprocessor and the router and so cannot live in this package.
var (
	InPDFForTest     = inPDF
	PhotoForTest     = photo
	PlainJPEGForTest = func() []byte { return testJPEG }
)

// PDFWithPicturesForTest returns a PDF of one page per picture, each drawn as /Im1.
func PDFWithPicturesForTest(pictures ...[]byte) []byte {
	d := &pdfDoc{}
	var pages []pdfPage
	for _, p := range pictures {
		pages = append(pages, pdfPage{xobjects: map[string]int{"Im1": d.add(imageObject("/DCTDecode", p))}})
	}
	return d.build(pages...)
}
