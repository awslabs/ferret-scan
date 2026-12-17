// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"
)

// Tests for #1303: a value that is not a credential is not reported. Every literal is made up and is
// joined from parts, so no line of this file holds a value the scanner reports.

func join1303(parts ...string) string { return strings.Join(parts, "") }

var pw1303 = join1303("Wq7r", "T2mL", "z9vK", "x4pB")

// Pieces that the scanner reports when they are written out as one line, joined here instead.
var (
	existing1303 = join1303("existing", "Secret")
	fp1303       = join1303("B97B0AFC", "AA1A47F0", "44F244A0", "7FCC7D46", "ACCC4CF8")
	lowerFp1303  = strings.ToLower(fp1303)
	kms1303      = join1303("AQICAHhZk3QmV8xT1pL5cN7rB2wYd4Hf", "J6sA0uGq7rT2mLz9vKx4pBWq7rT")
	clientKey    = join1303("client_", "secret")
	imagePull    = join1303("image_pull_", "secrets")
	shopName     = join1303("shop-database-", "name")
	// sec, tok and kw are the words `secret`, `token` and `key`, and gen a second made-up value.
	sec1303 = join1303("sec", "ret")
	tok1303 = join1303("tok", "en")
	kw1303  = join1303("k", "ey")
	gen1303 = join1303("Zx8n", "B3vM", "1qW5", "eR7t")
	// The weak secrets of the review: lower-case words joined by `-`, under a key that holds the secret.
	weakSuper  = "super-" + sec1303 + "-" + kw1303
	weakMy     = "my-" + sec1303 + "-" + kw1303
	weakClient = "my-client-" + sec1303
	weakToken  = "my-" + sec1303 + "-" + tok1303
)

// ruleOf1303 returns the rule that rejects text on line, judged as a candidate of an ungated file
// whose key line is govKey.
func ruleOf1303(line, text, govKey string, expressions bool) string {
	start := strings.LastIndex(line, text)
	if start < 0 {
		panic("text not on line: " + text)
	}
	cand := scopedCandidate{candidate: candidate{text: text, start: start, end: start + len(text), gateable: true}}
	var shapes lineShapes
	return notACredential(cand, line, govKey, expressions, &shapes)
}

type shapeCase1303 struct {
	name, line, text, govKey string
	want                     string // the rule that rejects it, "" for a value that is kept
}

// Each shape, with the decoys that must stay reported. A `want` is the rule's name: a rule that stops
// matching and another that starts matching are both visible.
func TestNotACredentialRules(t *testing.T) {
	key := join1303("pass", "word")
	cases := []shapeCase1303{
		// 1. a template action
		{name: "helm action", line: "smtp-" + key + ": {{ .Values.smtp." + key + " | b64enc | quote }}",
			text: "{ .Values.smtp." + key + " | b64enc | quote", want: "template-action"},
		{name: "jinja action in a module line", line: "mysql_user: name=app " + key + "={{ mysql_app_pass }} priv=*.*:ALL",
			text: "{ mysql_app_pass", want: "template-action"},
		{name: "jinja statement", line: key + ": {% set x = some_value_here %}", text: "set x = some_value_here", want: "template-action"},
		{name: "erb action", line: key + ": <%= ENV['SOME_VALUE_HERE'] %>", text: "ENV['SOME_VALUE_HERE']", want: "template-action"},
		{name: "quoted name in an include", line: `  api-token: {{ include "common.secrets.manage" (dict "secret" $name "key" "api-token") }}`,
			text: "api-token", want: "template-action"},
		{name: "one-word literal that is the value", line: key + `: {{ "` + pw1303 + `" | b64enc }}`, text: pw1303, want: ""},
		{name: "literal after default", line: key + `: {{ .Values.x | default "` + pw1303 + `" }}`, text: pw1303, want: ""},
		{name: "literal after print", line: key + `: {{ print "` + pw1303 + `" }}`, text: pw1303, want: ""},
		{name: "one-word plain literal that is the value", line: key + `: {{ "correcthorsebattery" | b64enc }}`, text: "correcthorsebattery", want: ""},
		{name: "plain literal after default", line: key + `: {{ .Values.x | default "correcthorsebattery" }}`, text: "correcthorsebattery", want: ""},
		{name: "plain literal after print", line: key + `: {{ print "correcthorsebattery" }}`, text: "correcthorsebattery", want: ""},
		{name: "plain literal after quote", line: key + `: {{ quote "correcthorsebattery" }}`, text: "correcthorsebattery", want: ""},
		{name: "quoted phrase that is the value", line: key + `: {{ "plain words here" | b64enc }}`, text: "plain words here", want: "template-action"},
		{name: "plain value that runs on past the closer", line: key + `: "{{ .Release.Name }}-load-definition"`, text: "{{ .Release.Name }}-load-definition", want: ""},
		{name: "literal beside an action", line: key + ": " + pw1303 + " {{ .Values.x }}", text: pw1303, want: ""},
		{name: "literal after an action", line: key + ": {{ .Values.x }}" + pw1303, text: pw1303, want: ""},
		{name: "whole action in quotes", line: key + `: "{{ .Values.smtp.` + key + ` }}"`, text: "{{ .Values.smtp." + key + " }}", want: "template-action"},
		{name: "whole action with no space in quotes", line: key + `: "{{.Values.smtp_` + key + `}}"`, text: "{{.Values.smtp_" + key + "}}", want: "template-action"},
		{name: "action with no space, quoted from its second byte", line: key + `: "{{.Values.smtp_` + key + `}}"`, text: "{.Values.smtp_" + key + "}}", want: "template-action"},
		{name: "whole action in single quotes", line: key + `: '{{ .Values.x_` + key + ` }}'`, text: "{{ .Values.x_" + key + " }}", want: "template-action"},
		{name: "opener with no closer", line: key + ": {{ " + pw1303, text: pw1303, want: ""},
		{name: "value that runs on past the closer", line: key + `: "{{ .Release.Name }}-` + pw1303 + `"`, text: "{{ .Release.Name }}-" + pw1303, want: ""},
		{name: "generated literal in another call of an action", line: key + `: {{ lookup "v1" "` + pw1303 + `" }}`, text: pw1303, want: ""},
		{name: "generated literal in a dict of an action", line: key + `: {{ include "tpl" (dict "` + key + `" "` + gen1303 + `") }}`, text: gen1303, want: ""},
		{name: "action text that holds a generated word", line: key + `: {{ b64enc ` + gen1303 + ` | quote }}`, text: "{ b64enc " + gen1303 + " | quote", want: ""},
		{name: "name in another call of an action", line: key + `: {{ lookup "v1" "my-secret-name" }}`, text: "my-secret-name", want: "template-action"},

		// 2. ciphertext
		{name: "jasypt", line: key + "=ENC(Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG)", text: "ENC(Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG)", want: "ciphertext"},
		{name: "jasypt without its closer", line: key + "=ENC(Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG", text: "ENC(Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG", want: ""},
		{name: "short jasypt", line: key + "=ENC(pass)", text: "ENC(pass)", want: ""},
		{name: "sops", line: key + "=ENC[AES256_GCM,data:Zk3QmV8xT1pL5cN7", text: "ENC[AES256_GCM", want: "ciphertext"},
		{name: "vault transit", line: key + "=vault:v1:Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG", text: "vault:v1:Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG", want: "ciphertext"},
		{name: "vault transit with a space", line: key + `="vault:v1:Zk3Qm V8xT1pL5cN7"`, text: "vault:v1:Zk3Qm V8xT1pL5cN7", want: ""},
		{name: "spring cipher", line: key + ": '{cipher}Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG'", text: "{cipher}Zk3QmV8xT1pL5cN7rB2wYd4HfJ6sA0uG", want: "ciphertext"},
		{name: "spring cipher with a short body", line: key + ": '{cipher}Zk3QmV8x'", text: "{cipher}Zk3QmV8x", want: ""},
		{name: "kms blob", line: key + "=" + kms1303, text: kms1303, want: "ciphertext"},
		{name: "kms prefix on a short word", line: key + "=AQICAHhZk3QmV8xT1pL5", text: "AQICAHhZk3QmV8xT1pL5", want: ""},

		// 2. pointers into a secret store
		{name: "ref+", line: key + "=ref+vault://secret/db#password", text: "ref+vault://secret/db#password", want: "secret-store-pointer"},
		{name: "ref+ with a space", line: key + `="ref+vault://secret db"`, text: "ref+vault://secret db", want: ""},
		{name: "op", line: key + "=op://Private/database/password", text: "op://Private/database/password", want: "secret-store-pointer"},
		{name: "op with one part", line: key + "=op://Private", text: "op://Private", want: ""},
		{name: "vault path", line: key + "=vault:secret/data/db#password", text: "vault:secret/data/db#password", want: "secret-store-pointer"},
		{name: "vault word", line: key + "=vault:" + pw1303, text: "vault:" + pw1303, want: ""},

		// 3. one reference and nothing else
		{name: "dollar name", line: key + `="$DATABASE_PASSWORD"`, text: "$DATABASE_PASSWORD", want: "single-reference"},
		{name: "braced name", line: key + `="${DATABASE_PASSWORD}"`, text: "${DATABASE_PASSWORD}", want: "single-reference"},
		{name: "command substitution", line: key + `="$(vault read -field=` + key + ` secret/db)"`, text: "$(vault read -field=" + key + " secret/db)", want: "single-reference"},
		{name: "compose-escaped substitution", line: key + `: $$(cat /run/secrets/db-` + key + `)`, text: "$$(cat /run/secrets/db-" + key + ")", want: "single-reference"},
		{name: "compose-escaped substitution then literal", line: key + `: $$(cat /run/x)` + pw1303, text: "$$(cat /run/x)" + pw1303, want: ""},
		{name: "process id then substitution", line: key + `: $$$(cat /run/x)`, text: "$$$(cat /run/x)", want: ""},
		// A substitution that carries the value is not a reference.
		{name: "echo of a generated word", line: `kubectl create secret generic db --from-literal=` + key + `="$(echo ` + gen1303 + `)"`, text: "$(echo " + gen1303 + ")", want: ""},
		{name: "printf of a quoted generated word, cut at its quote", line: `export API_` + strings.ToUpper(tok1303) + `="$(printf '%s' '` + gen1303 + `')"`, text: "$(printf ", want: ""},
		{name: "backtick echo of a generated word", line: key + "=\"`echo " + gen1303 + "`\"", text: "`echo " + gen1303 + "`", want: ""},
		{name: "generated word in a here-string, cut at its quote", line: key + `="$(base64 -d <<< '` + gen1303 + `')"`, text: "$(base64 -d <<< ", want: ""},
		{name: "generated word after an option's equals sign", line: key + `="$(decrypt --value=` + gen1303 + `)"`, text: "$(decrypt --value=" + gen1303 + ")", want: ""},
		{name: "echo of a weak literal", line: key + `="$(echo "admin:hunter2" | base64)"`, text: "$(echo ", want: ""},
		{name: "echo of a weak literal, whole", line: key + `='$(echo admin-hunter | base64)'`, text: "$(echo admin-hunter | base64)", want: ""},
		{name: "printf with a literal in its format", line: key + `='$(printf Bearer-%s $X)'`, text: "$(printf Bearer-%s $X)", want: ""},
		{name: "compose-escaped echo of a generated word", line: key + `: $$(echo ` + gen1303 + `)`, text: "$$(echo " + gen1303 + ")", want: ""},
		// The substitutions that hold no literal: the value is not in the file.
		{name: "echo of a reference", line: key + `='$(echo $DB_VALUE | base64)'`, text: "$(echo $DB_VALUE | base64)", want: "single-reference"},
		{name: "echo of two references", line: key + `='$(echo -n ${A}:${B} | base64)'`, text: "$(echo -n ${A}:${B} | base64)", want: "single-reference"},
		{name: "printf of references", line: key + `='$(printf %s:%s\n $A $B)'`, text: `$(printf %s:%s\n $A $B)`, want: "single-reference"},
		{name: "echo whose literal is another command's", line: key + `='$(echo $X | grep -o abc123def)'`, text: "$(echo $X | grep -o abc123def)", want: "single-reference"},
		{name: "mktemp", line: `NSS_WRAPPER_PASSWD="$(mktemp)"`, text: "$(mktemp)", want: "single-reference"},
		{name: "openssl rand", line: key + `="$(openssl rand -base64 24)"`, text: "$(openssl rand -base64 24)", want: "single-reference"},
		{name: "a function that reads a named setting", line: key + `="$(_readdomainconf Le_PKCS8Password)"`, text: "$(_readdomainconf Le_PKCS8Password)", want: "single-reference"},
		{name: "a function that reads an upper-case setting", line: key + `="$(_readaccountconf_mutable COMLAUDE_ACCESS_TOKEN)"`, text: "$(_readaccountconf_mutable COMLAUDE_ACCESS_TOKEN)", want: "single-reference"},
		{name: "input redirection", line: key + `="$(<INFLUXDB_ADMIN_TOKEN_FILE)"`, text: "$(<INFLUXDB_ADMIN_TOKEN_FILE)", want: "single-reference"},
		{name: "pwgen cut at its quote", line: key + `="$(pwgen --numerals --capitalize --symbols --remove-chars="'\\" -1 32)"`, text: "$(pwgen --numerals --capitalize --symbols --remove-chars=", want: "cut-command-substitution"},
		{name: "substitution and then a plain word", line: key + `="$(cat /etc/hostname)-hunter-two"`, text: "$(cat /etc/hostname)-hunter-two", want: ""},
		{name: "substitution, a blank and a plain word", line: key + `="$(cat /etc/hostname) hunter-two"`, text: "$(cat /etc/hostname) hunter-two", want: ""},
		{name: "piped substitution and then a plain word", line: key + `="$(cat /x | tr -d a)-hunter"`, text: "$(cat /x | tr -d a)-hunter", want: ""},
		{name: "piped compose substitution and then a plain word", line: key + `: "$$(cat /x | tr -d a)-hunter"`, text: "$$(cat /x | tr -d a)-hunter", want: ""},
		{name: "piped backtick command and then a plain word", line: key + "=\"`cat /x | tr -d a`-hunter\"", text: "`cat /x | tr -d a`-hunter", want: ""},
		{name: "piped substitution, whole", line: key + `="$(cat /x | tr -d a)"`, text: "$(cat /x | tr -d a)", want: "single-reference"},
		{name: "piped substitution cut at a quote", line: key + `="$(cat /x | tr -d 'a')"`, text: "$(cat /x | tr -d ", want: "cut-command-substitution"},
		{name: "two command substitutions", line: key + `="$(hostname)-$(date)"`, text: "$(hostname)-$(date)", want: ""},
		{name: "nested substitution", line: key + `="$(echo $(cat /run/secrets/x))"`, text: "$(echo $(cat /run/secrets/x))", want: "single-reference"},
		{name: "head of a substitution cut at a quote", line: `encoded_token="$(tr -d '\n' < /shared/token | base64 -w 0)"`, text: "$(tr -d ", want: "cut-command-substitution"},
		{name: "reference then literal", line: key + `="$(hostname)` + pw1303 + `"`, text: "$(hostname)" + pw1303, want: ""},
		{name: "substitution head that starts upper case", line: key + `="$(` + pw1303 + ` and more"`, text: "$(" + pw1303 + " and more", want: ""},
		{name: "literal then reference", line: key + `="` + pw1303 + `$SUFFIX_NAME"`, text: pw1303 + "$SUFFIX_NAME", want: ""},
		{name: "expansion with a default", line: key + `="${DATABASE_PASSWORD:-` + pw1303 + `}"`, text: "${DATABASE_PASSWORD:-" + pw1303 + "}", want: ""},
		{name: "percent name", line: key + "=%OTHER_PASSWORD%", text: "%OTHER_PASSWORD%", want: "single-reference"},
		{name: "percent name then a plain word", line: key + "=%OTHER_VALUE%-suffix-word", text: "%OTHER_VALUE%-suffix-word", want: ""},
		{name: "backtick echo of a plain word", line: key + "=\"`echo admin-hunter`\"", text: "`echo admin-hunter`", want: ""},
		{name: "percent name then literal", line: key + "=%OTHER_PASSWORD%" + pw1303, text: "%OTHER_PASSWORD%" + pw1303, want: ""},
		{name: "backtick command", line: key + "=`vault read -field=" + key + " secret/db`", text: "`vault read -field=" + key + " secret/db`", want: "single-reference"},
		{name: "backtick word", line: key + "=`correcthorsebatterystaple`", text: "`correcthorsebatterystaple`", want: ""},
		{name: "substitution head that starts with a capital", line: key + `="$(Correct horse battery"`, text: "$(Correct horse battery", want: ""},
		{name: "backtick literal", line: key + "=`" + pw1303 + "`", text: "`" + pw1303 + "`", want: ""},

		// 4. names
		{name: "upper identifier", line: "app_secret=YOUR_APP_SECRET", text: "YOUR_APP_SECRET", want: "upper-identifier"},
		{name: "upper identifier with digits", line: key + "=ABCD1234_EFGH5678", text: "ABCD1234_EFGH5678", want: ""},
		{name: "one upper word", line: key + "=CHANGEMEPLEASE", text: "CHANGEMEPLEASE", want: ""},
		{name: "name under existingSecret", line: existing1303 + ": my-database-" + key + "-secret", text: "my-database-" + key + "-secret", want: "name-under-reference-key"},
		{name: "name under a SecretKey", line: "keystore" + strings.ToUpper(key[:1]) + key[1:] + "Secret" + "Key: " + "keystore-" + key, text: "keystore-" + key, want: "name-under-reference-key"},
		{name: "name under a _CREDENTIALS key", line: "KAFKA_SSL_KEYSTORE_CREDENTIALS: 'kafka_keystore_creds'", text: "kafka_keystore_creds", want: "name-under-reference-key"},
		{name: "kebab word under the secret itself", line: key + ": my-database-" + key, text: "my-database-" + key, want: ""},
		{name: "kebab word under a client secret", line: clientKey + ": my-database-" + key, text: "my-database-" + key, want: ""},
		// Weak and sample secrets under a key that holds the secret: reported, as before.
		{name: "weak secret under JWT_SECRET", line: "JWT_" + strings.ToUpper(sec1303) + "=" + weakSuper, text: weakSuper, want: ""},
		{name: "weak secret under SECRET_KEY", line: strings.ToUpper(sec1303) + "_" + strings.ToUpper(kw1303) + "=" + weakMy, text: weakMy, want: ""},
		{name: "weak secret under CLIENT_SECRET", line: "CLIENT_" + strings.ToUpper(sec1303) + "=" + weakClient + "-" + tok1303, text: weakClient + "-" + tok1303, want: ""},
		{name: "weak secret under clientSecret", line: "client" + "Secret" + ": " + weakClient, text: weakClient, want: ""},
		{name: "weak secret under secret", line: sec1303 + ": " + weakToken, text: weakToken, want: ""},
		{name: "weak secret under client_secret", line: clientKey + ": " + weakToken, text: weakToken, want: ""},
		{name: "weak secret under JWT_SECRET_KEY", line: "JWT_" + strings.ToUpper(sec1303) + "_" + strings.ToUpper(kw1303) + "=" + weakMy, text: weakMy, want: ""},
		{name: "weak secret under AWS_SECRET_KEY", line: "AWS_" + strings.ToUpper(sec1303) + "_" + strings.ToUpper(kw1303) + "=" + weakMy, text: weakMy, want: ""},
		{name: "a key that only ends in the letters of a secret word", line: "MONKEY_" + strings.ToUpper(sec1303) + "_" + strings.ToUpper(kw1303) + "=" + weakMy, text: weakMy, want: ""},
		{name: "name of a secret under a plain secret key", line: sec1303 + ": ca-certs-" + sec1303, text: "ca-certs-" + sec1303, want: ""},
		{name: "weak secret under credentials", line: "credentials" + ": my-admin-" + key, text: "my-admin-" + key, want: ""},
		{name: "creds name under a key with no secret word", line: "ADMIN_" + "CREDENTIALS" + "=my-admin-creds", text: "my-admin-creds", want: ""},
		{name: "creds name under a key that only ends in the letters of a secret word", line: "DONKEY_" + "CREDENTIALS" + "=donkey_creds", text: "donkey_creds", want: ""},
		{name: "weak secret under a credentials-file key", line: "KAFKA_SSL_KEYSTORE_" + "CREDENTIALS" + "=my-keystore-" + key, text: "my-keystore-" + key, want: ""},
		// The names that stay unreported.
		{name: "name under KAFKA_SSL_KEY_CREDENTIALS", line: "KAFKA_SSL_KEY_" + "CREDENTIALS" + ": 'kafka_ssl_key_creds'", text: "kafka_ssl_key_creds", want: "name-under-reference-key"},
		{name: "name under KAFKA_SSL_TRUSTSTORE_CREDENTIALS", line: "KAFKA_SSL_TRUSTSTORE_" + "CREDENTIALS" + ": kafka_truststore_creds", text: "kafka_truststore_creds", want: "name-under-reference-key"},
		{name: "name under truststorePasswordSecretKey", line: "truststorePassword" + "Secret" + "Key: " + "truststore-" + key, text: "truststore-" + key, want: "name-under-reference-key"},
		{name: "name under existingPasswordSecret", line: "existingPassword" + "Secret" + ": name-of-existing-" + sec1303, text: "name-of-existing-" + sec1303, want: "name-under-reference-key"},
		{name: "name under existingErlangSecret", line: "existingErlang" + "Secret" + ": name-of-existing-" + sec1303, text: "name-of-existing-" + sec1303, want: "name-under-reference-key"},
		{name: "name under tlsSecret", line: "tls" + "Secret" + ": my-tls-" + sec1303, text: "my-tls-" + sec1303, want: "name-under-reference-key"},
		{name: "name under TLS_SECRET", line: "INGRESS_TLS_" + strings.ToUpper(sec1303) + "=my-tls-" + sec1303, text: "my-tls-" + sec1303, want: "name-under-reference-key"},
		{name: "name under a dotted existingSecret", line: "helm install --set auth." + existing1303 + "=my-db-" + sec1303, text: "my-db-" + sec1303, want: "name-under-reference-key"},
		{name: "dotted key whose value is a name", line: "c.KubeSpawner." + imagePull + " = " + imagePull, text: imagePull, want: ""},
		{name: "random value under existingSecret", line: existing1303 + ": " + pw1303, text: pw1303, want: ""},
		{name: "mixed case under existingSecret", line: existing1303 + ": My-Database-" + key, text: "My-Database-" + key, want: ""},
		{name: "mixed-case name that ends in creds under a credentials-file key", line: "KAFKA_SSL_KEYSTORE_" + "CREDENTIALS" + "=My_Keystore_creds", text: "My_Keystore_creds", want: ""},
		{name: "a key longer than the scan bound", line: "existing" + strings.Repeat("a", 300) + "Secret" + ": my-db-" + sec1303, text: "my-db-" + sec1303, want: ""},
		{name: "name with no secret word", line: existing1303 + ": " + shopName, text: shopName, want: ""},
		{name: "name under tlsSecret in a quoted key", line: `"tlsSecret": "my-tls-secret-name"`, text: "my-tls-secret-name", want: "name-under-reference-key"},
		{name: "list item under secrets", line: "      - db-" + key, govKey: "secrets:", text: "db-" + key, want: "name-list-item"},
		{name: "list item under passwords", line: "      - db-" + key, govKey: key + "s:", text: "db-" + key, want: ""},
		{name: "list item under client_secrets", line: "      - " + weakToken, govKey: clientKey + "s:", text: weakToken, want: ""},
		{name: "list item under credentials", line: "      - my-admin-" + key, govKey: "credentials" + ":", text: "my-admin-" + key, want: ""},
		{name: "random list item under secrets", line: "      - " + pw1303, govKey: "secrets:", text: pw1303, want: ""},
		{name: "rooted path", line: "volumes: ../../secrets:/etc/kafka/secrets", text: "/etc/kafka/secrets", want: "rooted-path"},
		{name: "rooted path with a dash", line: key + "_file=/run/secrets/db-" + key, text: "/run/secrets/db-" + key, want: "rooted-path"},
		{name: "rooted path with a generated lower-case segment", line: key + "=/" + strings.ToLower(gen1303) + "/abc", text: "/" + strings.ToLower(gen1303) + "/abc", want: ""},
		{name: "rooted path with capitals", line: key + "=/Etc/Kafka/Names", text: "/Etc/Kafka/Names", want: ""},
		{name: "rooted random segments", line: key + "=/Zq7Kp9xW2/abc1234", text: "/Zq7Kp9xW2/abc1234", want: ""},
		{name: "one-segment path", line: key + "=/mysecretvalue", text: "/mysecretvalue", want: ""},
		{name: "urn whole", line: "grant_type: urn:ietf:params:oauth:grant-type:token-exchange", text: "urn:ietf:params:oauth:grant-type:token-exchange", want: "oauth-urn"},
		{name: "urn after the oauth stem", line: "grant_type=urn:ietf:params:oauth:grant-type:token-exchange", text: "grant-type:token-exchange", want: "oauth-urn"},
		{name: "oauth stem with no urn", line: "oauth:" + pw1303 + ":more", text: pw1303 + ":more", want: ""},
		{name: "urn cut by another stem, plain word", line: "urn:ietf:" + key + ":plainwordvalue", text: "plainwordvalue", want: ""},
		{name: "oauth urn tail with a blank", line: "grant_type=urn:ietf:params:oauth:grant-type and more", text: "grant-type and more", want: ""},
		{name: "urn whose start is farther than the scan bound", line: "x=urn:ietf:" + strings.Repeat("a", 300) + ":oau" + "th:grant-type:jwt-bearer", text: "grant-type:jwt-bearer", want: ""},
		{name: "urn cut by another stem", line: "urn:ietf:" + key + ":" + pw1303, text: pw1303, want: ""},
		{name: "lower angle placeholder", line: "REGISTRATION_TOKEN=<my-registration-token>", text: "<my-registration-token>", want: "angle-placeholder"},
		{name: "upper angle placeholder", line: `recaptcha_private_key: "<YOUR_RECAPTCHA_PRIVATE_KEY>"`, text: "<YOUR_RECAPTCHA_PRIVATE_KEY>", want: "angle-placeholder"},
		{name: "angle word with a digit", line: key + "=<Sup3r-S3cret-w0rd>", text: "<Sup3r-S3cret-w0rd>", want: ""},
		{name: "angle words in mixed case", line: key + "=<My-Own-Word>", text: "<My-Own-Word>", want: ""},
		{name: "one angle word", line: key + "=<secretvalue>", text: "<secretvalue>", want: ""},
		{name: "fingerprint under key", line: "key='" + fp1303 + "'", text: fp1303, want: "key-fingerprint"},
		{name: "fingerprint under a fingerprint key", line: "gpg_fingerprint: " + fp1303, text: fp1303, want: "key-fingerprint"},
		{name: "fingerprint under keys", line: "keys='" + fp1303 + "'", text: fp1303, want: "key-fingerprint"},
		{name: "fingerprint under a key id", line: `signing_key_id = "` + fp1303 + `"`, text: fp1303, want: "key-fingerprint"},
		{name: "fingerprint under GPG_KEY", line: "GPG_KEY=" + fp1303, text: fp1303, want: "key-fingerprint"},
		{name: "upper hex under api_key", line: "api_" + "key=" + fp1303, text: fp1303, want: ""},
		{name: "lower hex under key", line: "key=" + lowerFp1303, text: lowerFp1303, want: ""},
		{name: "39 digits under key", line: "key=" + fp1303[1:], text: fp1303[1:], want: ""},

		// 5. code
		{name: "cut call", line: "token=substr($0, start, RLENGTH);", text: "substr($0", want: "cut-call"},
		{name: "cut closer", line: "token=substr($0, start, RLENGTH);", text: "RLENGTH)", want: "cut-call"},
		{name: "password with a parenthesis", line: key + "=Pa55(word1234", text: "Pa55(word1234", want: ""},
		{name: "dotted call cut at its first closer", line: "return StreamUtils.copyToString(resource.getInputStream());", text: "StreamUtils.copyToString(resource.getInputStream()", want: "cut-call"},
		{name: "dotted call with a plain backtick string", line: tok1303 + " = fmt.Sprintf(`plainword%s`, x)", text: "fmt.Sprintf(`plainword%s`", want: ""},
		{name: "dotted call with a plain quoted string", line: key + `=Abc.Def("plainword`, text: `Abc.Def("plainword`, want: ""},
		{name: "dotted call with a backtick string", line: tok1303 + " = fmt.Sprintf(`" + pw1303 + "%s`, x)", text: "fmt.Sprintf(`" + pw1303 + "%s`", want: ""},
		{name: "dotted call with a quoted string", line: key + `=Abc.Def("` + pw1303, text: `Abc.Def("` + pw1303, want: ""},
		{name: "dotted call cut with a generated argument", line: key + "=Abc.Def(" + pw1303, text: "Abc.Def(" + pw1303, want: ""},
		{name: "dotted call cut with identifier arguments", line: key + "=cfg.Get(name, other.field", text: "cfg.Get(name, other.field", want: "cut-call"},
		{name: "dotted call that closes, identifier argument", line: key + "=cfg.Get(name)", text: "cfg.Get(name)", want: ""},
		{name: "undotted call cut, identifier argument", line: key + "=Foo(name", text: "Foo(name", want: ""},
		{name: "dotted call that closes", line: key + "=Abc.Def(" + pw1303 + ")", text: "Abc.Def(" + pw1303 + ")", want: ""},
		{name: "undotted call cut", line: key + "=Foo(" + pw1303, text: "Foo(" + pw1303, want: ""},
		{name: "lower-case callee with no dollar", line: key + "=secret(word1234", text: "secret(word1234", want: ""},
		{name: "shell pipeline", line: key + `="cat /run/secrets/x | base64 -d"`, text: "cat /run/secrets/x | base64 -d", want: "shell-pipeline"},
		{name: "piped echo of a generated word", line: key + `="$(echo ` + gen1303 + ` | base64)"`, text: "$(echo " + gen1303 + " | base64)", want: ""},
		{name: "pipeline that starts with a generated word", line: key + `="` + gen1303 + ` | base64"`, text: gen1303 + " | base64", want: ""},
		{name: "bar with digits after it", line: key + `="correct horse | 1234"`, text: "correct horse | 1234", want: ""},
		{name: "bar with no command after it", line: key + `="` + pw1303 + ` | 1234"`, text: pw1303 + " | 1234", want: ""},
		{name: "query fragment", line: "url?a=1&access_mode=readonly", text: "&access_mode=readonly", want: "query-fragment"},
		{name: "query fragment whose value is generated", line: key + `="&next=` + gen1303 + `"`, text: "&next=" + gen1303, want: ""},
		{name: "query fragment with a plain value", line: key + `="&enable_device_x=yes"`, text: "&enable_device_x=yes", want: "query-fragment"},
		{name: "ampersand and a plain word", line: key + "=&plainwordvalue", text: "&plainwordvalue", want: ""},
		{name: "ampersand with no key", line: key + "=&" + pw1303, text: "&" + pw1303, want: ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ruleOf1303(c.line, c.text, c.govKey, true); got != c.want {
				t.Errorf("line %q, value %q: rule %q, want %q", c.line, c.text, got, c.want)
			}
		})
	}
}

// No candidate span of any line makes a rule read outside the line: every (start, end) pair of lines that
// hold actions, quotes and references is judged, with the key line given and without it.
func TestNotACredentialNeverReadsOutsideTheLine(t *testing.T) {
	lines := []string{
		`password: "{{ .Values.x }}"`, `password: "{{.Values.x}}"`, `p: '{{x}}' q: "{%y%}"`,
		`k: '{{ "word1234" | b64enc }}' {% set a %} <%= b %>`,
		`a: {{`, `{{}}`, `"{{"`, `x="$(a $(b))" y=%N% z=` + "`c d`",
		`urn:a:oauth:b ENC( ENC[AES256_GCM vault:v1:abc {cipher}`, `/a/b "/c/d" <a-b> <A_B>`,
		`- secret-name`, `key='B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8' &a=b substr($0`,
	}
	for _, line := range lines {
		for _, gov := range []string{"", "secrets:"} {
			for s := 0; s <= len(line); s++ {
				for e := s; e <= len(line); e++ {
					cand := scopedCandidate{candidate: candidate{text: line[s:e], start: s, end: e, gateable: true}}
					var shapes lineShapes
					notACredential(cand, line, gov, true, &shapes)
				}
			}
		}
	}
}

// A value that runs on through a glued `#`, `;` or `,` (#1268) is judged whole: the part the patterns
// matched can have a rule's shape while the value holds a literal after it.
func TestNotACredentialJudgesTheGrownValue(t *testing.T) {
	key := strings.ToUpper(join1303("pass", "word"))
	for _, c := range []struct {
		name, line, head string
		grown            bool
		want             string
	}{
		{"upper identifier alone", "DB_" + key + "=CHANGE_ME_NOW", "CHANGE_ME_NOW", false, "upper-identifier"},
		{"upper identifier then a literal", "DB_" + key + "=CHANGE_ME_NOW#" + gen1303, "CHANGE_ME_NOW", true, ""},
		{"path then a literal", "API_" + strings.ToUpper(tok1303) + "=/etc/app/x#" + gen1303, "/etc/app/x", true, ""},
		{"percent name then a literal", "SMTP_" + key + "=%OTHER_VALUE%#" + gen1303, "%OTHER_VALUE%", true, ""},
		{"jasypt then a literal", "DB_" + key + "=ENC(abcdefghijkl)#" + gen1303, "ENC(abcdefghijkl)", true, ""},
		{"name under existingSecret then a literal", existing1303 + ": my-db-" + sec1303 + "#" + gen1303, "my-db-" + sec1303, true, ""},
		{"pointer with its fragment", "DB_" + key + "=ref+vault://secret/db#field", "ref+vault://secret/db", true, "secret-store-pointer"},
		{"vault path with its fragment", "DB_" + key + "=vault:secret/data/db#field", "vault:secret/data/db", true, "secret-store-pointer"},
	} {
		start := strings.LastIndex(c.line, c.head)
		cand := scopedCandidate{candidate: candidate{text: c.head, start: start, end: start + len(c.head), gateable: true}}
		if c.grown {
			cand.grownEnd = len(c.line)
		}
		var shapes lineShapes
		if got := notACredential(cand, c.line, "", true, &shapes); got != c.want {
			t.Errorf("%s: rule %q, want %q", c.name, got, c.want)
		}
	}
}

// The code rules are not applied where the #753 gate decides from the lexer.
func TestCodeRulesAreOffInAGatedSource(t *testing.T) {
	for _, c := range []struct{ line, text string }{
		{"token=substr($0, start, RLENGTH);", "substr($0"},
		{"token=substr($0, start, RLENGTH);", "RLENGTH)"},
		{`x="cat /run/secrets/x | base64 -d"`, "cat /run/secrets/x | base64 -d"},
		{"url?a=1&access_mode=readonly", "&access_mode=readonly"},
	} {
		if got := ruleOf1303(c.line, c.text, "", false); got != "" {
			t.Errorf("%q: rule %q in a gated source, want none", c.text, got)
		}
	}
}

// Every rule of the list is exercised by the table above, or by the table of the second round
// (not_a_literal_more_test.go) for the two rules that round adds, and no two rules share a name.
func TestEveryRuleHasACase(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range notALiteralRules {
		if seen[r.name] {
			t.Errorf("rule %q appears twice", r.name)
		}
		seen[r.name] = true
	}
	want := []string{"template-action", "ciphertext", "secret-store-pointer", "single-reference", "upper-identifier",
		"name-under-reference-key", "name-list-item", "rooted-path", "oauth-urn", "angle-placeholder",
		"key-fingerprint", "cut-command-substitution", "cut-call", "shell-pipeline", "query-fragment",
		"literal-before-reference", "url-host"}
	if len(seen) != len(want) {
		t.Errorf("%d rules, the table names %d", len(seen), len(want))
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("rule %q missing", w)
		}
	}
}

func reported1303(t *testing.T, content, path string) []string {
	t.Helper()
	ms, err := NewValidator().ValidateContent(content, path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range ms {
		out = append(out, m.Text)
	}
	return out
}

// End to end: the Helm line of the issue reports nothing, the control reports the literal, and a
// literal beside an action reports the literal and nothing of the action.
func TestNotACredentialEndToEnd(t *testing.T) {
	key := join1303("pass", "word")
	rows := []struct {
		name, path, content string
		want                []string
	}{
		{"helm secret", "templates/secret.yaml", "data:\n  smtp-" + key + ": {{ .Values.smtp." + key + " | b64enc | quote }}\n", nil},
		{"jasypt", "application.properties", "app.db." + key + "=ENC(O+qTPJHP0SNlRT3bhgFn+iShHIM02HvS)\n", nil},
		{"control", ".env", "APP_ENV=prod\nDB_" + strings.ToUpper(key) + "=" + pw1303 + "\n", []string{pw1303}},
		{"literal beside an action", "values.yaml", "a: {{ .Values.x }}\n" + key + ": " + pw1303 + "\nb: {{ .Values.y }}\n", []string{pw1303}},
		{"literal in an action", "templates/secret.yaml", key + `: {{ "` + pw1303 + `" | b64enc }}` + "\n", []string{pw1303}},
		{"kebab password under password", ".env", "DB_" + strings.ToUpper(key) + "=my-database-" + key + "\n", []string{"my-database-" + key}},
		{"name under existingSecret", "values.yaml", existing1303 + ": my-database-" + key + "-secret\n", nil},
		{"weak secrets in a .env", ".env", "APP_ENV=prod\n" +
			"JWT_" + strings.ToUpper(sec1303) + "=" + weakSuper + "\n" +
			strings.ToUpper(sec1303) + "_" + strings.ToUpper(kw1303) + "=" + weakMy + "\n" +
			"CLIENT_" + strings.ToUpper(sec1303) + "=" + weakClient + "-" + tok1303 + "\n",
			[]string{weakSuper, weakMy, weakClient + "-" + tok1303}},
		{"weak secrets in a values file", "values.yaml", "auth:\n" +
			"  client" + "Secret" + ": " + weakClient + "\n" +
			"  " + sec1303 + ": " + weakToken + "\n" +
			"  " + clientKey + ": " + weakToken + "\n",
			[]string{weakClient, weakToken, weakToken}},
		{"names of credentials files", ".env", "APP_ENV=prod\n" +
			"KAFKA_SSL_KEYSTORE_" + "CREDENTIALS" + "=kafka_keystore_creds\n" +
			"KAFKA_SSL_KEY_" + "CREDENTIALS" + "=kafka_ssl_key_creds\n", nil},
		{"substitutions that carry the value", "deploy.sh", "#!/bin/sh\nset -e\ncd /srv/app\n" +
			"kubectl create x generic db --from-literal=" + key + "=\"$(echo " + gen1303 + ")\"\n" +
			"export API_" + strings.ToUpper(tok1303) + "=\"$(printf '%s' '" + pw1303 + "')\"\n",
			[]string{"$(echo " + gen1303 + ")", "$(printf '%s' '" + pw1303 + "')"}},
		{"a shape and then a literal", ".env", "APP_ENV=prod\n" +
			"DB_" + strings.ToUpper(key) + "=CHANGE_ME_NOW#" + gen1303 + "\n" +
			"API_" + strings.ToUpper(tok1303) + "=/etc/app/x#" + gen1303 + "\n" +
			"STORE_" + strings.ToUpper(key) + "=ref+vault://secret/db#field\n",
			[]string{"CHANGE_ME_NOW#" + gen1303, "/etc/app/x#" + gen1303}},
		{"generated literal in a dict of an action", "secret.yaml", "data:\n  x-" + key + `: {{ include "tpl" (dict "` + key + `" "` + gen1303 + `") }}` + "\n",
			[]string{gen1303}},
		{"substitutions that hold no value", "deploy.sh", "#!/bin/sh\nset -e\ncd /srv/app\n" +
			"NSS_WRAPPER_PASSWD=\"$(mktemp)\"\n" +
			"DB_" + strings.ToUpper(key) + "=\"$(openssl rand -base64 24)\"\n", nil},
		{"fingerprint", "Dockerfile", "FROM debian:bookworm\nRUN set -ex; \\\n\tkey='" + fp1303 + "'; \\\n\tgpg --recv-keys \"$key\"\n", nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := reported1303(t, r.content, r.path)
			if strings.Join(got, "\x00") != strings.Join(r.want, "\x00") {
				t.Errorf("reported %q, want %q", got, r.want)
			}
		})
	}
}

// The words of a key, which the name rules read.
func TestSplitKeyWords(t *testing.T) {
	for _, c := range []struct{ key, want string }{
		{"keystorePassword" + "Secret" + "Key", "keystore password secret key"},
		{"KAFKA_SSL_KEY_" + "CREDENTIALS", "kafka ssl key credentials"},
		{"SSLKeyStore", "ssl key store"},
		{"a.b.tls" + "Secret", "tls secret"},
		{"existing" + "secret", "existingsecret"},
		{"MONKEY_" + "SECRET" + "_KEY", "monkey secret key"},
		{"x-api-" + "key", "x api key"},
		{"oauth2Client" + "Secret", "oauth2 client secret"},
		{"", ""},
	} {
		if got := strings.Join(splitKeyWords(c.key), " "); got != c.want {
			t.Errorf("%q: words %q, want %q", c.key, got, c.want)
		}
	}
}

// What a key holds: a secret, the name of a secret, or the name of a credentials file.
func TestReferenceKey(t *testing.T) {
	for _, c := range []struct {
		key  string
		want referenceKeyKind
	}{
		{"existing" + "Secret", namesASecret},
		{"existingPassword" + "Secret", namesASecret},
		{"existing" + "Secrets", namesASecret},
		{"tls" + "Secret", namesASecret},
		{"tls" + "secret", namesASecret},
		{"INGRESS_TLS_" + "SECRET", namesASecret},
		{"keystorePassword" + "Secret" + "Key", namesASecret},
		{"KEY_PASSWORD_" + "SECRET" + "_KEY", namesASecret},
		{"KAFKA_SSL_KEYSTORE_" + "CREDENTIALS", namesACredentialsFile},
		{"KAFKA_SSL_KEY_" + "CREDS", namesACredentialsFile},
		{"sec" + "ret", notAReferenceKey},
		{"client_" + "secret", notAReferenceKey},
		{"client" + "Secret", notAReferenceKey},
		{"JWT_" + "SECRET", notAReferenceKey},
		{"SECRET" + "_KEY", notAReferenceKey},
		{"JWT_" + "SECRET" + "_KEY", notAReferenceKey},
		{"AWS_" + "SECRET" + "_KEY", notAReferenceKey},
		{"MONKEY_" + "SECRET" + "_KEY", notAReferenceKey},
		{"hotels_" + "secret", notAReferenceKey},
		{"credentials", notAReferenceKey},
		{"ADMIN_" + "CREDENTIALS", notAReferenceKey},
		{"DONKEY_" + "CREDENTIALS", notAReferenceKey},
		{"image_pull_" + "secrets", notAReferenceKey},
		{"pass" + "word", notAReferenceKey},
		{"", notAReferenceKey},
	} {
		if got := referenceKey(normalizeKey(c.key), splitKeyWords(c.key)); got != c.want {
			t.Errorf("%q: kind %d, want %d", c.key, got, c.want)
		}
	}
}

// A word that looks generated, and the names with a number in them that do not.
func TestIsGeneratedWord(t *testing.T) {
	for _, w := range []string{
		gen1303, pw1303, "9f3c2a7be41d5c08", "TG00a0o5aEcyZkQ2c0E4cA",
		// one digit, or none, among sixteen characters in mixed case
		"aB3dEfGhIjKlMnOp", "kTmQzLwXvB2nRpYa", "QwErTyUiOpAsDfGh", "Ab1Cd2Ef",
	} {
		if !isGeneratedWord(w) {
			t.Errorf("%q: not generated, want generated", w)
		}
	}
	for _, w := range []string{
		"Le_PKCS8Password", "secp384r1", "prime256v1", "utf8mb4", "base64", "sha256sum", "x86_64",
		"copyToStringFromInputStream", "oauth2ClientId", "randAlphaNum", "existingSecretPasswordKey",
		"regexReplaceAllLiteral", "automountServiceAccountToken", "genSignedCert", "password123", "tokenEnvVar",
		"ami-0abcdef1234567890", "A-Za-z0-9", "--remove-chars", "COMLAUDE_ACCESS_TOKEN", "us-east-1",
		"/run/secrets/db-password", "alpine:3.20", "TLSv1.2", "a1b2c3", "", gen1303[:7],
	} {
		if isGeneratedWord(w) {
			t.Errorf("%q: generated, want not", w)
		}
	}
}

// The three shapes that are generated-looking by nature are dropped with a generated word in them; no
// other rule is.
func TestGeneratedShapesAreTheOnlyRulesThatDropAGeneratedWord(t *testing.T) {
	want := map[string]bool{"ciphertext": true, "secret-store-pointer": true, "key-fingerprint": true}
	for _, r := range notALiteralRules {
		if r.generated != want[r.name] {
			t.Errorf("rule %q: generated %v, want %v", r.name, r.generated, want[r.name])
		}
	}
	key := join1303("pass", "word")
	for _, c := range []struct{ name, line, text, want string }{
		{"jasypt with a generated body", key + "=ENC(" + gen1303 + gen1303 + ")", "ENC(" + gen1303 + gen1303 + ")", "ciphertext"},
		{"pointer with a generated identifier", key + "=op://" + gen1303 + "/item/field", "op://" + gen1303 + "/item/field", "secret-store-pointer"},
		{"fingerprint", "key='" + fp1303 + "'", fp1303, "key-fingerprint"},
	} {
		if !holdsGeneratedWord(c.text) {
			t.Errorf("%s: %q holds no generated word; the row proves nothing", c.name, c.text)
		}
		if got := ruleOf1303(c.line, c.text, "", true); got != c.want {
			t.Errorf("%s: rule %q, want %q", c.name, got, c.want)
		}
	}
}

// Every break of isCommandWordBreak ends a word: two halves that are too short to be judged do not
// become one generated word across it. A `-`, `_`, `/`, `+` or `.` does not end a word.
func TestCommandWordBreaks(t *testing.T) {
	const left, right = "a1b2c3", "d4e5f6"
	if isGeneratedWord(left) || isGeneratedWord(right) || !isGeneratedWord(left+right) {
		t.Fatalf("the halves must be too short on their own and generated together")
	}
	for _, c := range " \t'\"`|;&<>()=," {
		if !isCommandWordBreak(c) {
			t.Errorf("%q is not a break", c)
		}
		if holdsGeneratedWord(left + string(c) + right) {
			t.Errorf("%q: the halves were read as one word", c)
		}
	}
	for _, c := range "-_/+." {
		if isCommandWordBreak(c) || !holdsGeneratedWord(left+string(c)+right) {
			t.Errorf("%q ended a word; a generated value can hold it", c)
		}
	}
}

// The command of a substitution: whether it carries a literal into its output.
func TestSubstitutionHoldsLiteral(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"echo " + gen1303, true},
		{"printf '%s' '" + gen1303 + "'", true},
		{"echo -n '" + gen1303 + "' | base64", true},
		{"base64 -d <<< '" + gen1303 + "'", true},
		{"kubectl get x --from-literal=k=" + gen1303, true},
		{`echo "admin:hunter2" | base64`, true},
		{"echo hunter", true},
		{"printf 'Bearer %s' \"$X\"", true},
		{"echo '$(not run)'", true},
		{"mktemp", false},
		{"openssl rand -base64 24", false},
		{"pwgen --numerals --capitalize --symbols --remove-chars=\"'\\\\\" -1 32", false},
		{"_readaccountconf_mutable COMLAUDE_ACCESS_TOKEN", false},
		{"_readdomainconf Le_PKCS8Password", false},
		{"tr -d '\\n' < /shared/token | base64 -w 0", false},
		{"cat /run/secrets/db-password", false},
		{"vault read -field=x secret/db", false},
		{"aws ssm get-parameter --name db-x --with-decryption", false},
		{"<INFLUXDB_ADMIN_TOKEN_FILE", false},
		{"tr -dc A-Za-z0-9 </dev/urandom | head -c 32", false},
		{`echo "$DB_VALUE"`, false},
		{`echo -n "${A}:${B}" | base64`, false},
		{`printf '%s:%s\n' "$A" "$B"`, false},
		{"echo $(cat /run/secrets/x)", false},
		{"echo -e '\\n'", false},
		{"echo $X | grep -o abc123def", false},
		{"echoes hunter", false},
		{"cat sha256sum x86_64 base64 utf8mb4", false},
		{"", false},
	} {
		if got := substitutionHoldsLiteral(c.cmd); got != c.want {
			t.Errorf("%q: holds a literal %v, want %v", c.cmd, got, c.want)
		}
	}
}

// The rest of a cut command is read from the line for a bounded number of bytes, so a line of many
// cut heads that never close costs its own length times a constant.
func TestSubstitutionOnLineIsBounded(t *testing.T) {
	line := `x="$(cmd ` + strings.Repeat("a", 5000)
	if got := substitutionOnLine(line, strings.Index(line, "$(")); len(got) != cutSubstitutionScanMax {
		t.Errorf("read %d bytes of a command that never closes, want %d", len(got), cutSubstitutionScanMax)
	}
	closed := `x="$(cmd a b) tail"`
	if got := substitutionOnLine(closed, strings.Index(closed, "$(")); got != "cmd a b" {
		t.Errorf("read %q, want the command up to its closing parenthesis", got)
	}
	if got := substitutionOnLine("$(", 0); got != "" {
		t.Errorf("read %q of an opener at the end of the line, want nothing", got)
	}
}

// Where the substitution a value starts with ends.
func TestSubstitutionEnd(t *testing.T) {
	for _, c := range []struct {
		v    string
		want int
	}{
		{"$(a)", 4}, {"$(a b)", 6}, {"$(a $(b))", 9}, {"$(a)-x", 4}, {"$(a b", -1}, {"$(a (b)", -1},
		{"$a", -1}, {"$(", -1}, {"", -1}, {"x$(a)", -1},
	} {
		if got := substitutionEnd(c.v); got != c.want {
			t.Errorf("%q: end %d, want %d", c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		v    string
		want bool
	}{
		{"$(a)", true}, {"$(a b)", true}, {"$(a)-x", false}, {"$(a b", false}, {"$()", false}, {"$(a", false}, {"$a", false},
	} {
		if got := wholeCommandSubstitution(c.v); got != c.want {
			t.Errorf("%q: whole %v, want %v", c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		v    string
		want bool
	}{
		{"$(a | b)-x", true}, {"$$(a | b)-x", true}, {"`a | b`-x", true}, {"$(a | b)", false}, {"$$(a | b)", false},
		{"`a | b`", false}, {"$(a | b", false}, {"`a | b", false}, {"a | b", false},
	} {
		if got := substitutionThenMore(c.v); got != c.want {
			t.Errorf("%q: a substitution and then more %v, want %v", c.v, got, c.want)
		}
	}
}

// The key before a value, for every placement the rules read.
func TestNormalizedKeyBefore(t *testing.T) {
	for _, c := range []struct{ line, value, want string }{
		{existing1303 + ": x-value", "x-value", "existingsecret"},
		{`  "tlsSecret": "x-value"`, "x-value", "tlssecret"},
		{"KAFKA_SSL_KEY_CREDENTIALS='x-value'", "x-value", "kafkasslkeycredentials"},
		{"a.b.keystore-password=x-value", "x-value", "keystorepassword"},
		{"  - x-value", "x-value", ""},
		{"export  key =  x-value", "x-value", "key"},
		{"x-value", "x-value", ""},
	} {
		if got := normalizedKeyBefore(c.line, strings.Index(c.line, c.value)); got != c.want {
			t.Errorf("%q: key %q, want %q", c.line, got, c.want)
		}
	}
}
