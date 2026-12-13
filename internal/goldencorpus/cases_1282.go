// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1282 cases: the word of a `${NAME:-word}` expansion is judged, not the operator and the
// closing brace. In their own file and appended from an init as cases_1197.go is. The self-scan reads
// this file, so no source line holds a value: each made-up value is joined at init, and every line
// below that holds one puts it after a quote, where no unquoted pattern reads it.

func init() {
	pw := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	k1 := strings.Join([]string{"Jd5t", "W9cG", "m3Vr", "8nPy"}, "")

	FileCases = append(FileCases,
		FileCase{
			Name: "file_env_expansion_references_1282",
			Description: "#1282: defaults whose word is another variable, a command or a message, and words " +
				"the value rules drop after `KEY=` (a placeholder, a rooted path, a short or lower-case word). " +
				"Nothing is reported: before, `-$POSTGRES_PASSWORD}`, `?POSTGRES_PASSWORD`, " +
				"`-your-api-key-here}` and `-/etc/ssl/private/server.key}` were API_KEY_OR_SECRET at 100 HIGH, " +
				"read from the name and `:` of the expansion as a key and a delimiter.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=staging\n" +
				"DB_PASSWORD=${DB_PASSWORD:-$POSTGRES_PASSWORD}\n" +
				"DB_PASSWORD=${DB_PASSWORD:=$POSTGRES_PASSWORD}\n" +
				"DB_PASSWORD=${DB_PASSWORD:+$POSTGRES_PASSWORD}\n" +
				"DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD}}\n" +
				"DB_PASSWORD=${DB_PASSWORD:-$(cat /run/secrets/db_password)}\n" +
				"POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set}\n" +
				"API_KEY=${API_KEY:-your-api-key-here}\n" +
				"TLS_PRIVATE_KEY=${TLS_PRIVATE_KEY:-/etc/ssl/private/server.key}\n" +
				"DB_PASSWORD=${DB_PASSWORD:-changeme}\n"),
		},
		FileCase{
			Name: "file_env_expansion_literal_words_1282",
			Description: "#1282: defaults whose word is a made-up password, with each operator, nested, and " +
				"holding a list. Each finding is the word alone, so every redacted copy keeps the operator " +
				"and every closing brace: `${DB_PASSWORD:-[API_KEY_OR_SECRET-REDACTED]}`. Before, the text " +
				"was the operator, the word and the brace, and the copy lost the brace.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=staging\n" +
				"DB_PASSWORD=${DB_PASSWORD:-" + pw + "}\n" +
				"DB_PASSWORD=${DB_PASSWORD:=" + pw + "}\n" +
				"DB_PASSWORD=${DB_PASSWORD:+" + pw + "}\n" +
				"DB_PASSWORD=${DB_PASSWORD:-${POSTGRES_PASSWORD:-" + pw + "}}\n" +
				"API_KEYS=${API_KEY:-" + pw + "," + k1 + "}\n"),
		},
		FileCase{
			Name: "file_compose_expansion_words_1282",
			Description: "#1282: Compose interpolation. A reference and a required variable's message report " +
				"nothing; `$$` after `${` is Compose's literal dollar sign, so `$$<pw>` is the word and is " +
				"reported whole, and the nested default is judged by its inner word.",
			Checks:   []string{"SECRETS"},
			Filename: "docker-compose.yml",
			Content: []byte("services:\n  app:\n    image: app:3\n    environment:\n" +
				"      - API_KEY=${API_KEY:-$DEFAULT_API_KEY}\n" +
				"      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?database password required}\n" +
				"      - DB_PASSWORD=${DB_PASSWORD:-$$" + pw + "}\n" +
				"      - SESSION_SECRET=${SESSION_SECRET:-${FALLBACK_SECRET:-" + k1 + "}}\n"),
		},
		FileCase{
			Name: "file_shell_expansion_words_1282",
			Description: "#1282: an entrypoint script. The references and the command substitution report " +
				"nothing; the literal default is reported as the word, and the redacted copy keeps " +
				"`${DB_PASSWORD:-` and `}\"`, so it still parses.",
			Checks:   []string{"SECRETS"},
			Filename: "entrypoint.sh",
			Content: []byte("#!/bin/sh\n" +
				"DB_HOST=\"${DB_HOST:-localhost}\"\n" +
				"export PGPASSWORD=\"${PGPASSWORD:-$POSTGRES_PASSWORD}\"\n" +
				"ACCOUNT_TOKEN=\"${ACCOUNT_TOKEN:-$(read_account_conf ACCOUNT_TOKEN)}\"\n" +
				"DB_PASSWORD=\"${DB_PASSWORD:-" + pw + "}\"\n" +
				"exec app\n"),
		},
		FileCase{
			Name: "file_makefile_expansion_words_1282",
			Description: "#1282: a Makefile recipe, where `$${` is make's escaped `${` and `$$NAME` the shell's " +
				"`$NAME`: the reference reports nothing, and the literal word, nested or not, is reported alone.",
			Checks:   []string{"SECRETS"},
			Filename: "Makefile",
			Content: []byte("run:\n" +
				"\tDB_PASSWORD=$${DB_PASSWORD:-$$POSTGRES_PASSWORD} ./run\n" +
				"\tDB_PASSWORD=$${DB_PASSWORD:-$${POSTGRES_PASSWORD:-" + pw + "}} ./run\n"),
		},
	)
}
