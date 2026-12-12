// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

// candidatesUnderEveryGrammar is keywordCandidates under each value grammar, concatenated. The line
// gate's contract holds for all of them: a line it rejects has no candidate under any grammar.
func candidatesUnderEveryGrammar(v *Validator, line string) []candidate {
	var out []candidate
	for _, g := range []unquotedValueGrammar{grammarCutAtSeparator, grammarConfigLiteral, grammarShellWord} {
		out = append(out, v.keywordCandidatesFor(line, g)...)
	}
	return out
}
