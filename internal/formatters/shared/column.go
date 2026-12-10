package shared

import "strconv"

// LineColumn renders a finding's position as "line:column" when the detector
// recorded a column (1-based byte offset into the decoded line, see
// detector.Match.StartColumn), and as the bare line otherwise. A finding with no
// literal span (a synthesised match) has no column and keeps the line-only form.
func LineColumn(line, startColumn int) string {
	if startColumn > 0 {
		return strconv.Itoa(line) + ":" + strconv.Itoa(startColumn)
	}
	return strconv.Itoa(line)
}

// ColumnCell renders a column value for tabular output, empty when absent.
func ColumnCell(column int) string {
	if column > 0 {
		return strconv.Itoa(column)
	}
	return ""
}
