// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// One more #1303 case: a key in hex or in base32 handed to a command inside a substitution. In its
// own file and appended from an init, as cases_1303.go is. The self-scan reads this file, so every
// made-up literal is joined at init and put after a quote or a `$`.

func init() {
	hex32 := strings.Join([]string{"70065cf3", "88cff148", "24276359", "07571785"}, "")
	hex40 := strings.Join([]string{"ed608afb", "149b691c", "fcd6d74c", "517548b4", "dbad4115"}, "")
	seed := strings.Join([]string{"NFPGXEWC", "NN6X3TB4"}, "")
	itemID := strings.ToLower(strings.Join([]string{"HBQR2UNF", "WWUG6BIA", "X6YZW5SY", "J2TRK5XB"}, ""))
	hexAlphabet := strings.Join([]string{"01234567", "89abcdef"}, "")
	resourceID := strings.Join([]string{"i-0abcdef", "1234567890"}, "")
	pw := strings.ToUpper(strings.Join([]string{"pass", "word"}, ""))
	tok := strings.ToUpper(strings.Join([]string{"tok", "en"}, ""))

	FileCases = append(FileCases, FileCase{
		Name: "file_shell_encoded_keys_in_commands_1303",
		Description: "#1303: a command substitution that is handed a key carries the value, whatever the order " +
			"of the key's characters. A hex key of 32 and of 40 characters and a base32 seed of 16, each one " +
			"that changes between letters and digits at few places, are reported as they were in v2.9.1. " +
			"The hex alphabet given to `tr`, the identifier of a cloud resource and an item identifier in " +
			"lower-case base32 are no value, and those three lines report nothing.",
		Checks:   []string{"SECRETS"},
		Filename: "deploy.sh",
		Content: []byte("#!/bin/sh\nset -e\ncd /srv/app\n" +
			"export API_" + tok + "=\"$(unwrap --key " + hex32 + ")\"\n" +
			"export DB_" + pw + "=\"$(decrypt --value=" + hex40 + ")\"\n" +
			"export MFA_" + tok + "=\"$(oathtool --totp -b " + seed + ")\"\n" +
			"ADMIN_" + pw + "=\"$(tr -dc " + hexAlphabet + " < /dev/urandom | head -c 32)\"\n" +
			"HOST_" + pw + "=\"$(aws ec2 get-password-data --instance-id " + resourceID + ")\"\n" +
			"VAULT_" + pw + "=\"$(op item get " + itemID + " --fields label)\"\n" +
			"./run\n"),
	})
}
