// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1281 cases: a list of credentials under a plural key reports every member, as the same list under
// the singular key does. In their own file and appended from an init as cases_1282.go is. The self-scan
// reads this file, so no source line holds a value or an assignment: each made-up key is joined at init,
// and each line is assembled by list1281 from its key, its delimiter and its members.

// list1281 is one line: key, delim, and the members joined by sep.
func list1281(key, delim, sep string, members ...string) string {
	return key + delim + strings.Join(members, sep) + "\n"
}

func init() {
	k1 := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	k2 := strings.Join([]string{"Xy8s", "U3nM", "a0wL", "y5qC"}, "")
	k3 := strings.Join([]string{"Zk9q", "V4oN", "b1xM", "z6rD"}, "")

	FileCases = append(FileCases,
		FileCase{
			Name: "file_env_plural_key_lists_1281",
			Description: "#1281: lists of made-up keys under plural keys, separated by `,`, `;` and `, `, and in " +
				"the word of an expansion. Every member is reported, at the band of the first, and every " +
				"redacted copy masks each one; the expansion's copy keeps the operator and the brace. Before, " +
				"only the first member of each list was reported (`-<k1>` in the expansion) and the copy kept " +
				"the rest. The walk after a plural head ends where it ends after a singular one: at the next " +
				"pair and at a reference.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=staging\n" +
				list1281("API_KEYS", "=", ",", k1, k2) +
				list1281("TOKENS", "=", ",", k1, k2, k3) +
				list1281("PASSWORDS", "=", ";", k1, k2) +
				list1281("JWT_SECRETS", "=", ", ", k1, k2) +
				list1281("API_KEYS", "=${API_KEYS:-", ",", k1, k2+"}") +
				list1281("ALLOWED_TOKENS", "=", ",", k3, "NEXT_KEY=on") +
				list1281("CLIENT_KEYS", "=", ",", k3, "$OTHER_KEYS")),
		},
		FileCase{
			Name: "file_yaml_plural_key_lists_1281",
			Description: "#1281: a YAML list of made-up keys on the line of a plural key reports every member, " +
				"as the bracketed collection and the block sequence under a plural key already did. Before, " +
				"`api_keys: <k1>, <k2>` reported <k1> alone.",
			Checks:   []string{"SECRETS"},
			Filename: "config.yaml",
			Content: []byte("auth:\n" +
				list1281("  api_keys", ": ", ", ", k1, k2) +
				list1281("  client_secrets", ": ", ",", k3, k1) +
				list1281("  tokens", ": [", ", ", k1, k2+"]") +
				"  passwords:\n" +
				list1281("    - ", "", "", k1) +
				list1281("    - ", "", "", k2)),
		},
	)
}
