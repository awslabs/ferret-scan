// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1280 cases of step 3: a made-up password on a plain `KEY=value` line is HIGH where the other
// lines of the file are commands or prose, as it is in a file of settings. In their own file,
// appended from an init as cases_1280.go is. The self-scan reads this file, so no source line holds a
// value or an assignment: the value is joined at init and each line is assembled from its key.
//
// Each file keeps the share of its `key=value` lines under the 0.3 that types a document
// Configuration (5 of 20 and 5 of 18 lines that count), so that the points come from the line and not
// from the document: every boosted finding records `assignment_form_boost` and none `config_file_boost`.

func init() {
	pw := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	db := strings.Join([]string{"DB_", "PASSWORD"}, "")
	tok := strings.Join([]string{"API_", "TOKEN"}, "")
	word := strings.Join([]string{"pass", "word"}, "")

	FileCases = append(FileCases,
		FileCase{
			Name: "file_shell_plain_assignment_among_commands_1280",
			Description: "#1280, step 3: a made-up password on a plain `KEY=value` line of a script whose other " +
				"lines are commands: unquoted, quoted, and indented before a command. Every one is HIGH, " +
				"as the same line is in a .env; before, each was 85 MEDIUM and ferret-scan run with the " +
				"published hook's arguments exited 0. An assignment after a command, a command flag and a " +
				"comment keep 85 MEDIUM. A reference and a number under a secret word report nothing, as " +
				"before. The redacted copy masks every value.",
			Checks:   []string{"SECRETS"},
			Filename: "provision.sh",
			Content: []byte("#!/bin/sh\nset -e\n" +
				db + "=" + pw + "\n" +
				tok + "=\"" + pw + "\"\n" +
				"cd /srv/app\n./migrate --all\n./seed --if-empty\n" +
				"start() {\n" +
				"    " + db + "='" + pw + "' ./worker --once\n" +
				"}\n" +
				"start\n" +
				"cd /srv/app; " + db + "=" + pw + "\n" +
				"mysql --" + word + "=" + pw + " -u root app\n" +
				"# " + db + "=" + pw + "\n" +
				db + "=\"$OTHER_" + strings.ToUpper(word) + "\"\n" +
				strings.ToUpper(word) + "_MIN_LENGTH=12\n" +
				"./warm-cache\n./notify --channel ops\n./healthcheck --retries 5\n./rotate-logs\n./cleanup --older-than 7d\n./run\n"),
		},
		FileCase{
			Name: "file_runbook_plain_assignment_1280",
			Description: "#1280, step 3: a made-up password in a runbook whose other lines are prose. The line " +
				"`KEY=value` and the label `Password: value` are HIGH; before, each was 85 MEDIUM. On a " +
				"line that starts with a label, a URL or a log level, the `:` is no key: the assignment " +
				"further along keeps 85 MEDIUM.",
			Checks:   []string{"SECRETS"},
			Filename: "runbook.txt",
			Content: []byte("Runbook for the orders worker\n\n" +
				"Restart the worker when the queue is full.\n" +
				"Check the dashboard for errors before and after.\n" +
				"Page the on-call if the queue stays red for ten minutes.\n" +
				"Rotate the credentials after every incident.\n\n" +
				"The worker reads its settings from the environment\n\n" +
				db + "=" + pw + "\n\n" +
				"The console sign-in of the operator\n\n" +
				"P" + word[1:] + ": " + pw + "\n\n" +
				"What the old notes say, kept here until the next review\n\n" +
				"Example: " + word + "=" + pw + "\n" +
				"https://console.example.com/login?" + word + "=" + pw + "\n" +
				"INFO: login user=bob " + word + "=" + pw + " ok\n\n" +
				"Write the outcome in the ticket.\n" +
				"Ask the owner of the queue to confirm.\n" +
				"Tell the on-call that the worker is back.\n" +
				"Keep this page next to the pager.\n" +
				"Then close the ticket.\n"),
		},
	)
}
