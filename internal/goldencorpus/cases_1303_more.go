// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// Two more #1303 cases: the second round of values that are not a credential, as the files of public
// repositories write them. In their own file and appended from an init, as cases_1303.go is. The
// self-scan reads this file, so every secret word and every made-up literal is joined at init.

func init() {
	pw := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	gen := strings.Join([]string{"Zx8n", "B3vM", "1qW5", "eR7t"}, "")
	sec := strings.Join([]string{"sec", "ret"}, "")
	word := strings.Join([]string{"pass", "word"}, "")
	tok := strings.Join([]string{"tok", "en"}, "")
	key := strings.Join([]string{"k", "ey"}, "")
	SEC, WORD, TOK, KEY := strings.ToUpper(sec), strings.ToUpper(word), strings.ToUpper(tok), strings.ToUpper(key)
	camelSec := SEC[:1] + sec[1:]
	camelWord := WORD[:1] + word[1:]
	awsName := "AWS_" + SEC + "_ACCESS_" + KEY

	FileCases = append(FileCases,
		FileCase{
			Name: "file_shell_more_values_that_are_no_credential_1303",
			Description: "#1303, second round, in a script: the host of a URL after a reference and an empty " +
				"password, the head of a signing key glued to the name of a variable, a scheme before a command " +
				"substitution, and the tail of an ARN. None is a value: lines 4 to 7 report nothing, where " +
				"they read 70, 100, 85 and 100 before. The literals beside the same shapes are reported as " +
				"before: a generated value before a reference, a weak value of eight bytes before one, and a " +
				"command that carries the value.",
			Checks:   []string{"SECRETS"},
			Filename: "deploy.sh",
			Content: []byte("#!/bin/sh\nset -e\ncd /srv/app\n" +
				"X_API_URL=\"https://$X_API_" + KEY + ":@api.example.net/v1\"\n" +
				"k" + camelSec + "=\"AWS4$" + awsName + "\"\n" +
				"ARGO_" + TOK + "=\"Bearer $(kubectl get x $NAME -o=jsonpath='{.data.y}' | base64 -d)\"\n" +
				SEC + "_ARN=\"arn:aws:secretsmanager:us-east-1:123456789012:" + sec + ":prod/db-AbCdEf\"\n" +
				"SIGNING_" + WORD + "=\"" + pw + "$" + awsName + "\"\n" +
				"DB_" + WORD + "=\"hunter22$SUFFIX_NAME\"\n" +
				"API_" + TOK + "=\"x$(echo " + gen + ")\"\n" +
				"./run\n"),
		},
		FileCase{
			Name: "file_yaml_more_values_that_are_no_credential_1303",
			Description: "#1303, second round, in a values file: the name of a Secret under a key that says " +
				"what the Secret holds, one secret word in angle brackets, two tools' lookups of the " +
				"environment, and a call cut at the quote of its first argument. Lines 1 to 9 report nothing, " +
				"where the three names read 100, 75 and 100 before, the two lookups 100 and 75 and the call " +
				"100 (the placeholder of line 5 is reported where the file is a README, not here). A weak " +
				"secret under a key that holds the secret, a lookup of a generated word and a name under a " +
				"key that holds passwords are reported as before.",
			Checks:   []string{"SECRETS"},
			Filename: "values.yaml",
			Content: []byte("initdbScripts" + camelSec + ": init-scripts-" + sec + "\n" +
				"startdbScripts" + camelSec + ": start-scripts-" + sec + "\n" +
				"extraEnvVars" + camelSec + ": logstash-" + sec + "s\n" +
				"security:\n" +
				"  elastic" + camelWord + ": \"<" + WORD + ">\"\n" +
				"  api_" + key + ": os.environ/OPENAI_API_" + KEY + "\n" +
				"  app_" + sec + ": '%env(APP_" + SEC + ")%'\n" +
				"  hub_config: |\n" +
				"    db_" + word + " = get_" + sec + "_value(\"hub.db." + word + "\", None)\n" +
				"auth:\n" +
				"  client" + camelSec + ": my-client-" + sec + "\n" +
				"  api_" + key + ": os.environ/" + gen + "\n" +
				"  tls:\n" +
				"    " + word + "s" + camelSec + ": my-stores-" + word + "\n"),
		},
	)
}
