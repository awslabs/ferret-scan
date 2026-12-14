// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1253 case, in its own file as cases_1197.go is: a .docx whose Author, Manager and Company
// properties hold one space each, next to a Last Modified By that holds a name. The file is built
// here from text, as the issue's mkblank.py builds space.docx, so nothing opaque is committed.

// blankPropertiesDOCX1253 is BuildDOCX with docProps/app.xml added for Manager and Company, the two
// extended properties the issue measured at HIGH.
func blankPropertiesDOCX1253(creator, lastModifiedBy, manager, company string) []byte {
	parts := docxParts("word/document.xml", creator, lastModifiedBy,
		[]string{"Quarterly facilities report. No issues were found."})
	for i, p := range parts {
		switch p.name {
		case "[Content_Types].xml":
			parts[i].body = strings.Replace(p.body, `</Types>`,
				`<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>`, 1)
		case "_rels/.rels":
			parts[i].body = strings.Replace(p.body, `</Relationships>`,
				`<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>`, 1)
		}
	}
	app := xmlDecl + `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">` +
		`<Company>` + escapeXML(company) + `</Company><Manager>` + escapeXML(manager) + `</Manager></Properties>`
	return buildOOXML(append(parts, ooxmlPart{"docProps/app.xml", app}))
}

func init() {
	editor := strings.Join([]string{"Tobias", "Achterberg"}, " ")
	FileCases = append(FileCases, FileCase{
		Name: "file_docx_blank_properties",
		Description: "#1253: Author, Manager and Company hold one space each and Last Modified By holds a name. " +
			"Only the name is reported. A field with no value discloses nothing; before, each blank one was " +
			"reported with its label as the text, at the field's boost: MANAGER_INFO 100 \"Manager:\", " +
			"COMPANY_INFO 95 \"Company:\" and AUTHOR_INFO 90 \"Author:\", all HIGH, so a hook that runs the " +
			"METADATA check blocked the file, and a redacted copy reported them again.",
		Checks:              []string{"METADATA", "PERSON_NAME"},
		Filename:            "blank_properties.docx",
		Content:             blankPropertiesDOCX1253(" ", editor, " ", " "),
		EnablePreprocessors: true,
	})
}
