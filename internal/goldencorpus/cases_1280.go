// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1280 cases: a made-up password written after `export`, `ENV` or `ARG`, as a YAML list item or
// under a dotted key is HIGH, as the same value after a plain `KEY=` in a `.env` is. In their own file,
// appended from an init as cases_1281.go is. The self-scan reads this file, so no source line holds a
// value or an assignment: the value is joined at init and each line is assembled from its key.

func init() {
	pw := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	db := strings.Join([]string{"DB_", "PASSWORD"}, "")
	tok := strings.Join([]string{"API_", "TOKEN"}, "")
	spring := strings.Join([]string{"spring.datasource.", "password"}, "")
	hyph := strings.Join([]string{"db-", "password"}, "")

	FileCases = append(FileCases,
		FileCase{
			Name: "file_shell_export_among_commands_1280",
			Description: "#1280: `export`, `declare -x`, `readonly` and `local` before a made-up password in a " +
				"deploy script whose other lines are commands. Every one is HIGH, as the plain line in a " +
				".env is; before, each was 85 MEDIUM and ferret-scan run with the published hook's arguments " +
				"exited 0. A comment line, a command flag and an assignment after a command are not boosted " +
				"and the redacted copy masks every value.",
			Checks:   []string{"SECRETS"},
			Filename: "deploy.sh",
			Content: []byte("#!/bin/sh\nset -e\n" +
				"export " + db + "=" + pw + "\n" +
				"declare -x " + tok + "=" + pw + "\n" +
				"cd /srv/app\n./migrate\n" +
				"readonly " + db + "=\"" + pw + "\"\n" +
				"# export " + db + "=" + pw + "\n" +
				"mysql --password=" + pw + " -u root app\n" +
				"./run\n"),
		},
		FileCase{
			Name: "file_dockerfile_env_arg_1280",
			Description: "#1280: `ENV` and `ARG` before a made-up password in a Dockerfile, with several " +
				"assignments on one line. HIGH; before, 85 MEDIUM. `ARG VERSION=1.2.3` holds no keyword.",
			Checks:   []string{"SECRETS"},
			Filename: "Dockerfile",
			Content: []byte("FROM alpine:3.20\nARG VERSION=1.2.3\nRUN apk add --no-cache curl\n" +
				"ENV " + db + "=" + pw + "\n" +
				"ARG " + tok + "=" + pw + "\n" +
				"ENV APP_HOME=/srv/app " + db + "=" + pw + "\n" +
				"CMD [\"/srv/app/run\"]\n"),
		},
		FileCase{
			Name: "file_properties_dotted_key_1280",
			Description: "#1280: a made-up password under a dotted key and under a hyphenated key in a " +
				"Spring properties file. HIGH; before, 85 MEDIUM.",
			Checks:   []string{"SECRETS"},
			Filename: "application.properties",
			Content: []byte("server.port=8080\nspring.datasource.username=app\n" +
				spring + "=" + pw + "\n" +
				hyph + "=" + pw + "\n"),
		},
		FileCase{
			Name: "file_runbook_list_item_1280",
			Description: "#1280: a made-up password in a list item of a runbook whose other lines are prose, next " +
				"to a list item with no keyword. HIGH; before, 85 MEDIUM.",
			Checks:   []string{"SECRETS"},
			Filename: "runbook.txt",
			Content: []byte("Rotate the credentials after the deploy.\n\nSteps:\n- stop the worker\n" +
				"- " + db + "=" + pw + "\n" +
				"- start the worker again\n"),
		},
	)
}
