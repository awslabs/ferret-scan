// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package goldencorpus

import "strings"

// The #1303 cases: a value that is not a credential (a template action, ciphertext, a pointer into a
// secret store, a reference, a name, a piece of code) is not reported, and a literal beside one still
// is. In their own file and appended from an init as cases_1282.go is. The self-scan reads this file,
// so every made-up literal is joined at init and put after a quote or a `$`.

func init() {
	pw := strings.Join([]string{"Wq7r", "T2mL", "z9vK", "x4pB"}, "")
	k1 := strings.Join([]string{"Jd5t", "W9cG", "m3Vr", "8nPy"}, "")
	// A KMS blob, a kebab word under the secret itself and a dotted key whose value is a name: lines the
	// scanner still reports, so none of them is written out here.
	kms := strings.Join([]string{"AQICAHhZk3QmV8xT1pL5cN7rB2wYd4Hf", "J6sA0uGq7rT2mLz9vKx4pBWq7rT2mLz9vKx4pB"}, "")
	kebab := strings.Join([]string{"my-database-", "pass", "word"}, "")
	dotted := strings.Join([]string{"c.KubeSpawner.image_pull_", "secrets", " = image_pull_", "secrets"}, "")
	pwKey := strings.Join([]string{"pass", "word"}, "")
	// The words `secret`, `token` and `key`, and two more made-up values, joined at init for the same
	// reason: the weak secrets below are lines the scanner reports.
	sec := strings.Join([]string{"sec", "ret"}, "")
	tok := strings.Join([]string{"tok", "en"}, "")
	kw := strings.Join([]string{"k", "ey"}, "")
	secU, tokU, kwU := strings.ToUpper(sec), strings.ToUpper(tok), strings.ToUpper(kw)
	creds := strings.Join([]string{"CREDEN", "TIALS"}, "")
	gen1 := strings.Join([]string{"Zx8n", "B3vM", "1qW5", "eR7t"}, "")
	gen2 := strings.Join([]string{"Lm4k", "J9hG", "2fD6", "sA8p"}, "")

	FileCases = append(FileCases,
		FileCase{
			Name: "file_helm_template_actions_1303",
			Description: "#1303: a Helm Secret template. Every value is a template action, or a name inside one: " +
				"nothing is reported, and the redacted copy is the template unchanged. Before, " +
				"`{ .Values.smtp.password | b64enc | quote` and the quoted names inside `include` were " +
				"API_KEY_OR_SECRET at 97 to 100 HIGH, and a redacted copy read `smtp-password: " +
				"{[API_KEY_OR_SECRET-REDACTED] }}`.",
			Checks:   []string{"SECRETS"},
			Filename: "secret.yaml",
			Content: []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: shop\ndata:\n" +
				"  smtp-password: {{ .Values.smtp.password | b64enc | quote }}\n" +
				"  api-token: {{ include \"common.secrets.passwords.manage\" (dict \"secret\" $name \"key\" \"api-token\") }}\n" +
				"  automountServiceAccountToken: {{ .Values.automountServiceAccountToken }}\n"),
		},
		FileCase{
			Name: "file_helm_literal_beside_action_1303",
			Description: "#1303: a literal beside a template action is still a credential. The literal that stands " +
				"alone, a one-word string literal that is the value of an action, the one after `default` and " +
				"a generated-looking literal anywhere in an action are reported and redacted; the actions and " +
				"a name inside one stay as they are in the copy.",
			Checks:   []string{"SECRETS"},
			Filename: "secret.yaml",
			Content: []byte("data:\n" +
				"  a-password: {{ .Values.a }}\n" +
				"  b-password: " + pw + "\n" +
				"  d-password: {{ \"" + pw + "\" | b64enc }}\n" +
				"  e-password: {{ .Values.e | default \"" + k1 + "\" }}\n" +
				"  f-password: {{ include \"tpl\" (dict \"" + pwKey + "\" \"" + gen1 + "\") }}\n" +
				"  g-password: {{ lookup \"v1\" \"Secret\" .Release.Namespace \"my-secret-name\" }}\n"),
		},
		FileCase{
			Name: "file_env_ciphertext_and_pointers_1303",
			Description: "#1303: ciphertext and pointers into a secret store report nothing: Jasypt `ENC(...)`, SOPS " +
				"`ENC[AES256_GCM,...`, Vault transit, Spring Cloud `{cipher}`, a KMS blob, `ref+vault://`, " +
				"`op://` and a Vault path. The two literals are the controls and stay reported, one of them " +
				"after a `vault:` that is no pointer.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=prod\n" +
				"DB_PASSWORD=ENC(Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG)\n" +
				"DB_TOKEN=ENC[AES256_GCM,data:Zk3QmV8xT1pL5cN7,iv:Yd4HfJ6sA0uGq7rT,tag:mLz9vKx4pBWq7rT2,type:str]\n" +
				"DB_SECRET=vault:v1:Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG\n" +
				"API_SECRET={cipher}Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uGq7rT2mLz9vKx4pB\n" +
				"KMS_PASSWORD=" + kms + "\n" +
				"STORE_PASSWORD=ref+vault://secret/db#password\n" +
				"OP_PASSWORD=op://Private/database/password\n" +
				"VAULT_PASSWORD=vault:secret/data/db#password\n" +
				"DB_PASSWORD=" + pw + "\n" +
				"VAULT_TOKEN=vault:" + k1 + "\n"),
		},
		FileCase{
			Name: "file_values_names_1303",
			Description: "#1303: the names of secrets, of keys inside a secret and of credentials files report " +
				"nothing: `existingSecret`, a `SecretKey`, a `_CREDENTIALS` key, a bare list item under " +
				"`secrets:`, a rooted path, an OAuth URN and a placeholder in angle brackets. A kebab word " +
				"under `password:` and a random value under `existingSecret` are reported, and so is " +
				"`c.KubeSpawner.image_pull_secrets`, a dotted key whose value is a name.",
			Checks:   []string{"SECRETS"},
			Filename: "values.yaml",
			Content: []byte("auth:\n" +
				"  existingSecret: my-database-password-secret\n" +
				"  keystorePasswordSecretKey: keystore-password\n" +
				"  KAFKA_SSL_KEYSTORE_CREDENTIALS: 'kafka_keystore_creds'\n" +
				"volumes:\n  - ../../secrets:/etc/kafka/secrets\n" +
				"  grant_type: \"urn:ietf:params:oauth:grant-type:jwt-bearer\"\n" +
				"  registration_token: \"<my-registration-token>\"\n" +
				"secrets:\n  - db-password\n" +
				"services:\n  db:\n    secrets:\n      - db-password\n" +
				dotted + "\n" +
				pwKey + ": " + kebab + "\n" +
				"existingSecret: " + pw + "\n"),
		},
		FileCase{
			Name: "file_env_weak_secrets_1303",
			Description: "#1303: a weak or sample secret under a key that holds the secret is still a secret. " +
				"`JWT_SECRET`, `SECRET_KEY`, `CLIENT_SECRET` and `ADMIN_CREDENTIALS` hold lower-case words joined " +
				"by `-`, and each is reported at 100 HIGH, as before; so is a password under a key that names a " +
				"credentials file. The three names of the Kafka image's credentials files are not reported: the " +
				"key ends in `CREDENTIALS` after `KEYSTORE`, `KEY` or `TRUSTSTORE`, and the name ends in `creds`.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=prod\n" +
				"JWT_" + secU + "=super-" + sec + "-" + kw + "\n" +
				secU + "_" + kwU + "=my-" + sec + "-" + kw + "\n" +
				"CLIENT_" + secU + "=my-client-" + sec + "-" + tok + "\n" +
				"ADMIN_" + creds + "=my-admin-" + pwKey + "\n" +
				"KAFKA_SSL_KEYSTORE_" + creds + "=my-keystore-" + pwKey + "\n" +
				"KAFKA_SSL_KEYSTORE_" + creds + "=" + "kafka_keystore" + "_creds" + "\n" +
				"KAFKA_SSL_KEY_" + creds + "=" + "kafka_ssl_key" + "_creds" + "\n" +
				"KAFKA_SSL_TRUSTSTORE_" + creds + "=" + "kafka_truststore" + "_creds" + "\n"),
		},
		FileCase{
			Name: "file_values_weak_secrets_and_names_1303",
			Description: "#1303: in a values file, `clientSecret`, `secret`, `client_secret` and `credentials` hold " +
				"the secret, and a weak one is reported at 100 HIGH, as before. `existingSecret`, " +
				"`existingPasswordSecret`, `existingErlangSecret`, `tlsSecret` and a `...PasswordSecretKey` hold " +
				"the name of a Secret or of a key inside one, and report nothing. `secret: ca-certs-" + sec + "` is " +
				"reported: nothing in the key says it is a name.",
			Checks:   []string{"SECRETS"},
			Filename: "values.yaml",
			Content: []byte("auth:\n" +
				"  client" + "Secret" + ": my-client-" + sec + "\n" +
				"  " + sec + ": my-" + sec + "-" + tok + "\n" +
				"  client_" + sec + ": my-" + sec + "-" + tok + "\n" +
				"  " + strings.ToLower(creds) + ": my-admin-" + pwKey + "\n" +
				"  " + sec + ": ca-certs-" + sec + "\n" +
				"  existingSecret: name-of-existing-secret\n" +
				"  existingPasswordSecret: name-of-existing-secret\n" +
				"  existingErlangSecret: name-of-existing-secret\n" +
				"  tlsSecret: my-tls-secret\n" +
				"  keystorePasswordSecretKey: keystore-password\n" +
				"  truststorePasswordSecretKey: truststore-password\n"),
		},
		FileCase{
			Name: "file_shell_substitution_literals_1303",
			Description: "#1303: a command substitution is a reference only when the value is not in the file. " +
				"`$(echo <value>)`, `$(printf '%s' '<value>')` and `$(echo <value> | base64)` carry the value and " +
				"are reported as before; `$(mktemp)`, `$(openssl rand -base64 24)`, a `pwgen` call, a function " +
				"that reads a setting and `$(echo \"$OTHER\")` hold none and report nothing.",
			Checks:   []string{"SECRETS"},
			Filename: "deploy.sh",
			Content: []byte("#!/bin/sh\nset -e\ncd /srv/app\n" +
				"kubectl create " + sec + " generic db --from-literal=" + pwKey + "=\"$(echo " + gen1 + ")\"\n" +
				"export API_" + tokU + "=\"$(printf '%s' '" + gen2 + "')\"\n" +
				"export DB_" + strings.ToUpper(pwKey) + "=\"$(echo " + gen1 + " | base64)\"\n" +
				"NSS_WRAPPER_PASSWD=\"$(mktemp)\"\n" +
				"SESSION_SECRET=\"$(openssl rand -base64 24)\"\n" +
				"MYSQL_ROOT_PASSWORD=\"$(pwgen --numerals --capitalize --symbols --remove-chars=\"'\\\\\" -1 32)\"\n" +
				"SMTP_PASSWORD=\"$(_readaccountconf_mutable SMTP_PASSWORD)\"\n" +
				"DB_PASSWORD=\"$(echo \"$OTHER_PASSWORD\")\"\n" +
				"./run\n"),
		},
		FileCase{
			Name: "file_env_shape_then_literal_1303",
			Description: "#1303: a value that starts with one of the shapes and runs on through a glued `#` " +
				"(#1268) is judged whole. An upper-case identifier, a rooted path and a `%NAME%` reference with " +
				"a made-up password after the `#` are reported whole, as before, so every redacted copy masks " +
				"the password; a `ref+vault://` pointer and a Vault path with their `#field` report nothing.",
			Checks:   []string{"SECRETS"},
			Filename: ".env",
			Content: []byte("APP_ENV=prod\n" +
				"DB_" + strings.ToUpper(pwKey) + "=CHANGE_ME_NOW#" + gen1 + "\n" +
				"API_" + tokU + "=/etc/app/x#" + gen1 + "\n" +
				"SMTP_" + strings.ToUpper(pwKey) + "=%OTHER_VALUE%#" + gen2 + "\n" +
				"STORE_PASSWORD=ref+vault://secret/db#field\n" +
				"VAULT_PASSWORD=vault:secret/data/db#field\n"),
		},
		FileCase{
			Name: "file_shell_references_1303",
			Description: "#1303: a value that is one reference and nothing else reports nothing: `$NAME`, `${NAME}`, " +
				"`$(...)`, a backtick command and the head of a substitution cut at a quote. A reference " +
				"beside a literal is reported, as is the literal after `${NAME:-` (#1282).",
			Checks:   []string{"SECRETS"},
			Filename: "deploy.sh",
			Content: []byte("#!/bin/sh\nset -e\ncd /srv/app\n" +
				"DB_PASSWORD=\"$DATABASE_PASSWORD\"\n" +
				"DB_PASSWORD=\"${DATABASE_PASSWORD}\"\n" +
				"DB_PASSWORD=\"$(vault read -field=password secret/db)\"\n" +
				"DB_PASSWORD=\"`vault read -field=password secret/db`\"\n" +
				"encoded_token=\"$(tr -d '\\n' < /shared/token | base64 -w 0)\"\n" +
				"export DB_PASSWORD=\"$(hostname)" + pw + "\"\n" +
				"./run\n"),
		},
	)
}
