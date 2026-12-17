// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"
)

// Tests for the second round of #1303: seven more shapes of a value that is not a credential, each
// one read as HIGH in a public repository. Two are rules of their own (the host of a URL after an
// empty password, a reference after a literal too short to be reported) and five widen a rule that
// was there (an ARN is a pointer, a tool's lookup of the environment is one reference, a Secret that
// holds scripts is named by its key, one secret word in angle brackets is a placeholder, a call is
// cut at the quote of its first argument).
//
// The helpers and the made-up values are those of not_a_literal_test.go. Every line is assembled, so
// that no line of this file holds an assignment the scanner reports.

var (
	upSec1303  = strings.ToUpper(sec1303)
	upKey1303  = strings.ToUpper(kw1303)
	upTok1303  = strings.ToUpper(tok1303)
	awsName    = "AWS_" + upSec1303 + "_ACCESS_" + upKey1303
	apiKeyName = "API_" + upKey1303
	// camelSecret is the word as a Helm key ends with it.
	camelSecret = strings.ToUpper(sec1303[:1]) + sec1303[1:]
)

func TestMoreValuesThatAreNoCredential(t *testing.T) {
	key := join1303("pass", "word")
	arnHead := "arn:aws:secretsmanager:us-east-1:123456789012:" + sec1303 + ":"
	cases := []shapeCase1303{
		// The host of a URL after an empty password.
		{name: "host after an empty password", line: `AD_API_URL="https://$AD_` + apiKeyName + `:@api.alwaysdata.com/v1"`, text: "@api.alwaysdata.com/v1", want: "url-host"},
		{name: "host with a port and a path", line: "DB_URL=postgres://$DB_" + upKey1303 + ":@db.internal:5432/app", text: "@db.internal:5432/app", want: "url-host"},
		{name: "host that is an address", line: "API_URL=https://$" + apiKeyName + ":@10.0.0.5/v1", text: "@10.0.0.5/v1", want: "url-host"},
		{name: "host after a user that is a word", line: "URL=https://" + tok1303 + ":@api.example.com", text: "@api.example.com", want: "url-host"},
		{name: "at sign under a key", line: key + ": @plainwordvalue", text: "@plainwordvalue", want: ""},
		// The password itself, a plain word, right after the user's colon: a value, not a host.
		{name: "password after the user's colon", line: "URL=https://" + tok1303 + ":plainwordvalue", text: "plainwordvalue", want: ""},
		// The rule is the empty-password shape it was measured on: a host after a user with no colon,
		// and one after a password, are left as they were.
		{name: "host after a user with no password", line: "URL=https://" + tok1303 + "@api.example.com", text: "@api.example.com", want: ""},
		{name: "host after a password", line: "URL=https://" + tok1303 + ":plainwordvalue@api.example.com", text: "@api.example.com", want: ""},
		{name: "at sign in quotes under a key", line: key + `="@plainwordvalue"`, text: "@plainwordvalue", want: ""},
		{name: "pair with no scheme", line: `curl -u "$` + apiKeyName + `:@plainwordvalue"`, text: "@plainwordvalue", want: ""},
		{name: "second at sign", line: "URL=https://$" + apiKeyName + ":@first@api.example.com", text: "@first@api.example.com", want: ""},
		{name: "colon after a path", line: "URL=https://example.com/" + key + ":@plainwordvalue", text: "@plainwordvalue", want: ""},
		{name: "empty user", line: "URL=https://:@plainwordvalue", text: "@plainwordvalue", want: ""},
		{name: "blank in the user", line: "URL=https://a b:@plainwordvalue", text: "@plainwordvalue", want: ""},
		{name: "at sign and a symbol", line: "URL=https://$" + apiKeyName + ":@-plainwordvalue", text: "@-plainwordvalue", want: ""},
		{name: "at sign alone", line: "URL=https://$" + apiKeyName + ":@", text: "@", want: ""},
		{name: "generated word after the at sign", line: "URL=https://$" + apiKeyName + ":@" + gen1303, text: "@" + gen1303, want: ""},
		{name: "user longer than the scan bound", line: "URL=https://" + strings.Repeat("a", 300) + ":@api.example.com", text: "@api.example.com", want: ""},

		// A reference after a literal too short to be reported on its own.
		{name: "head of a signing key and a name", line: "k" + camelSecret + `="AWS4$` + awsName + `"`, text: "AWS4$" + awsName, want: "literal-before-reference"},
		{name: "head and a braced name", line: "k" + camelSecret + `="AWS4${` + awsName + `}"`, text: "AWS4${" + awsName + "}", want: "literal-before-reference"},
		{name: "head with a dash and a name", line: upTok1303 + `="ci-$CI_JOB_ID"`, text: "ci-$CI_JOB_ID", want: "literal-before-reference"},
		{name: "seven bytes and a name", line: key + `="hunter2$SUFFIX_NAME"`, text: "hunter2$SUFFIX_NAME", want: "literal-before-reference"},
		{name: "name and a semicolon", line: key + "=AWS4$SOME_NAME;", text: "AWS4$SOME_NAME;", want: "literal-before-reference"},
		{name: "name and the backtick of a code span", line: "Set `" + key + "=AWS4$SOME_NAME` first", text: "AWS4$SOME_NAME`", want: "literal-before-reference"},
		{name: "name, a semicolon and a plain word", line: key + "=AWS4$SOME_NAME;plainword", text: "AWS4$SOME_NAME;plainword", want: ""},
		{name: "eight bytes and a name", line: key + `="hunter22$SUFFIX_NAME"`, text: "hunter22$SUFFIX_NAME", want: ""},
		{name: "name of one word", line: key + `="AWS4$SUFFIX"`, text: "AWS4$SUFFIX", want: ""},
		{name: "dollar and a lower-case word", line: key + "=Pass$word_value", text: "Pass$word_value", want: ""},
		{name: "dollar and capitalised words", line: key + "=Admin$Ecret_Value", text: "Admin$Ecret_Value", want: ""},
		{name: "name with a digit", line: key + `="AWS4$S3_BUCKET_NAME"`, text: "AWS4$S3_BUCKET_NAME", want: ""},
		{name: "name with a word of one letter", line: key + `="AWS4$A_NAME"`, text: "AWS4$A_NAME", want: ""},
		{name: "name and then a literal", line: key + `="ab-$SOME_NAME-cd"`, text: "ab-$SOME_NAME-cd", want: ""},
		{name: "escaped dollar", line: key + `="AWS4\$SOME_NAME"`, text: `AWS4\$SOME_NAME`, want: ""},
		{name: "braced name that is not closed", line: key + `="AWS4${SOME_NAME"`, text: "AWS4${SOME_NAME", want: ""},
		{name: "scheme and a command cut at a quote", line: "ARGO_" + upTok1303 + `="Bearer $(kubectl get x $NAME -o=jsonpath='{.data.y}' | base64 -d)"`, text: "Bearer $(kubectl get x $NAME -o=jsonpath=", want: "literal-before-reference"},
		{name: "colon and a command cut at a quote", line: `redis_credentials=":$(encode_url "$REDIS_VALUE")"`, text: ":$(encode_url ", want: "literal-before-reference"},
		{name: "letter and a whole command", line: key + `="x$(cat /run/secrets/db)"`, text: "x$(cat /run/secrets/db)", want: "literal-before-reference"},
		{name: "command that carries a generated word", line: key + `="x$(echo ` + gen1303 + `)"`, text: "x$(echo " + gen1303 + ")", want: ""},
		{name: "command that writes a plain word", line: key + `="x$(echo admin-hunter)"`, text: "x$(echo admin-hunter)", want: ""},
		{name: "cut command that carries a generated word", line: key + `="x$(printf '%s' '` + gen1303 + `')"`, text: "x$(printf ", want: ""},
		{name: "command and then a plain word", line: key + `="x$(cat /etc/hostname)-hunter-two"`, text: "x$(cat /etc/hostname)-hunter-two", want: ""},
		{name: "parenthesis with no argument", line: key + "=Pa$(word)", text: "Pa$(word)", want: ""},
		{name: "parenthesis with no argument and more", line: key + "=Pa$(word)12", text: "Pa$(word)12", want: ""},
		{name: "command word that starts with a capital", line: key + `="x$(Cat /run/secrets/db)"`, text: "x$(Cat /run/secrets/db)", want: ""},
		{name: "eight bytes and a command", line: key + `="basicpw:$(cat /run/secrets/db)"`, text: "basicpw:$(cat /run/secrets/db)", want: ""},

		// A tool's own lookup of the environment is one reference.
		{name: "symfony lookup", line: sec1303 + ": '%env(APP_" + upSec1303 + ")%'", text: "%env(APP_" + upSec1303 + ")%", want: "single-reference"},
		{name: "symfony lookup with a processor", line: key + ": '%env(resolve:DATABASE_VALUE)%'", text: "%env(resolve:DATABASE_VALUE)%", want: "single-reference"},
		{name: "symfony lookup with two processors", line: key + ": '%env(default:fallback_name:APP_VALUE)%'", text: "%env(default:fallback_name:APP_VALUE)%", want: "single-reference"},
		{name: "symfony lookup of a generated word", line: key + ": '%env(" + gen1303 + ")%'", text: "%env(" + gen1303 + ")%", want: ""},
		{name: "symfony lookup with a blank", line: key + ": '%env(APP VALUE)%'", text: "%env(APP VALUE)%", want: ""},
		{name: "symfony lookup of nothing", line: key + ": '%env()%'", text: "%env()%", want: ""},
		{name: "symfony lookup and then a plain word", line: key + ": '%env(APP_VALUE)%-suffix'", text: "%env(APP_VALUE)%-suffix", want: ""},
		{name: "symfony lookup with no closer", line: key + ": '%env(APP_VALUE)'", text: "%env(APP_VALUE)", want: ""},
		{name: "litellm lookup", line: "api_" + kw1303 + ": os.environ/OPENAI_" + apiKeyName, text: "os.environ/OPENAI_" + apiKeyName, want: "single-reference"},
		{name: "litellm lookup of one word", line: "api_" + kw1303 + ": os.environ/API" + upKey1303, text: "os.environ/API" + upKey1303, want: "single-reference"},
		{name: "litellm lookup of a generated word", line: "api_" + kw1303 + ": os.environ/" + gen1303, text: "os.environ/" + gen1303, want: ""},
		{name: "litellm lookup with a second segment", line: "api_" + kw1303 + ": os.environ/app/value", text: "os.environ/app/value", want: ""},
		{name: "litellm lookup of nothing", line: "api_" + kw1303 + ": os.environ/", text: "os.environ/", want: ""},
		{name: "litellm lookup and then a plain word", line: "api_" + kw1303 + ": os.environ/SOME_VALUE-suffix", text: "os.environ/SOME_VALUE-suffix", want: ""},
		{name: "another path that ends in a name", line: key + ": my.environ/SOME_VALUE", text: "my.environ/SOME_VALUE", want: ""},

		// An ARN is a pointer, and so is the part of one a secret word leaves as the value.
		{name: "tail of an ARN with placeholders", line: `"valueFrom": "arn:aws:secretsmanager:REGION:ACCOUNT_ID:` + sec1303 + `:shop/db_` + key + `"`, text: "shop/db_" + key, want: "secret-store-pointer"},
		{name: "tail of an ARN with its random suffix", line: upSec1303 + `_ARN="` + arnHead + `prod/db-AbCdEf"`, text: "prod/db-AbCdEf", want: "secret-store-pointer"},
		{name: "whole ARN", line: key + "=" + arnHead + "prod/db-AbCdEf", text: arnHead + "prod/db-AbCdEf", want: "secret-store-pointer"},
		{name: "ARN of another partition", line: "x: arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:" + sec1303 + ":prod/db-AbCdEf", text: "prod/db-AbCdEf", want: "secret-store-pointer"},
		{name: "ARN with no region and no account", line: "x=arn:aws:s3:::" + sec1303 + ":bucket-name-here", text: "bucket-name-here", want: "secret-store-pointer"},
		{name: "ARN at the start of the line", line: arnHead + "prod/db-name", text: "prod/db-name", want: "secret-store-pointer"},
		{name: "ARN in a code span", line: "The task reads `" + arnHead + "prod/db-name` at start.", text: "prod/db-name", want: "secret-store-pointer"},
		{name: "ARN in a table", line: "| valueFrom |" + arnHead + "prod/db-name|", text: "prod/db-name", want: "secret-store-pointer"},
		{name: "whole ARN in a code span", line: key + ": `" + arnHead + "prod/db-name`", text: arnHead + "prod/db-name", want: "secret-store-pointer"},
		{name: "word that ends in arn", line: "x=barn:aws:s3:::" + sec1303 + ":" + pw1303, text: pw1303, want: ""},
		{name: "whole value that ends in arn", line: key + "=barn:aws:s3:::plainwordvalue", text: "arn:aws:s3:::plainwordvalue", want: ""},
		{name: "secret word and a colon with no ARN", line: `note="` + sec1303 + ":" + pw1303 + `"`, text: pw1303, want: ""},
		{name: "word that starts arn and is no ARN", line: "x=arn:" + sec1303 + ":" + pw1303, text: pw1303, want: ""},
		{name: "ARN with three fields", line: "x=arn:aws:iam:" + sec1303 + ":" + pw1303, text: pw1303, want: ""},
		{name: "ARN and then another word", line: "arn:aws:iam::123456789012:role/x " + sec1303 + ":" + pw1303, text: pw1303, want: ""},
		{name: "ARN whose head is farther than the scan bound", line: "x=arn:aws:secretsmanager:us-east-1:123456789012:" + strings.Repeat("a", 300) + ":" + sec1303 + ":prod/db-name", text: "prod/db-name", want: ""},
		{name: "ARN tail with a blank", line: `x="` + arnHead + `prod db"`, text: "prod db", want: ""},

		// The name of a Secret under a key that says what the Secret holds.
		{name: "name under initScriptsSecret", line: "initScripts" + camelSecret + "=init-scripts-" + sec1303, text: "init-scripts-" + sec1303, want: "name-under-reference-key"},
		{name: "name under startdbScriptsSecret", line: "startdbScripts" + camelSecret + ": start-scripts-" + sec1303, text: "start-scripts-" + sec1303, want: "name-under-reference-key"},
		{name: "name under certificatesSecret", line: "tls.certificates" + camelSecret + `="certificates-tls-` + sec1303 + `"`, text: "certificates-tls-" + sec1303, want: "name-under-reference-key"},
		{name: "name under extraEnvVarsSecret", line: "extraEnvVars" + camelSecret + ": logstash-" + sec1303 + "s", text: "logstash-" + sec1303 + "s", want: "name-under-reference-key"},
		{name: "name with no secret word under initScriptsSecret", line: "initScripts" + camelSecret + "=special-scripts-sensitive", text: "special-scripts-sensitive", want: ""},
		{name: "random value under initScriptsSecret", line: "initScripts" + camelSecret + ": " + pw1303, text: pw1303, want: ""},
		{name: "name under passwordsSecret", line: "tls." + key + "s" + camelSecret + "=my-stores-" + key, text: "my-stores-" + key, want: ""},
		{name: "name under a script secret in the singular", line: "script" + camelSecret + ": my-script-" + sec1303, text: "my-script-" + sec1303, want: ""},
		{name: "weak secret under a key that only holds the word scripts", line: "scripts_" + sec1303 + "_" + kw1303 + ": " + weakMy, text: weakMy, want: ""},

		// One secret word in angle brackets.
		{name: "one angle word in upper case", line: "elastic" + strings.ToUpper(key[:1]) + key[1:] + `: "<` + strings.ToUpper(key) + `>"`, text: "<" + strings.ToUpper(key) + ">", want: "angle-placeholder"},
		{name: "one angle word in lower case", line: strings.ToUpper(key) + "=<" + key + ">", text: "<" + key + ">", want: "angle-placeholder"},
		{name: "one angle word: token", line: upTok1303 + "=<" + upTok1303 + ">", text: "<" + upTok1303 + ">", want: "angle-placeholder"},
		{name: "one angle word: key", line: upKey1303 + "=<" + kw1303 + ">", text: "<" + kw1303 + ">", want: "angle-placeholder"},
		{name: "one angle word in title case", line: key + "=<" + strings.ToUpper(key[:1]) + key[1:] + ">", text: "<" + strings.ToUpper(key[:1]) + key[1:] + ">", want: ""},
		{name: "one angle word and a digit", line: key + "=<" + key + "1>", text: "<" + key + "1>", want: ""},
		{name: "one angle word that is no secret word", line: key + "=<CHANGEME>", text: "<CHANGEME>", want: ""},
		{name: "secret word with no closing bracket", line: key + "=<" + key, text: "<" + key, want: ""},

		// A call cut at the quote of its first argument.
		{name: "call cut at its first argument", line: "    db_" + key + " = get_" + sec1303 + `_value("hub.db.` + key + `", None)`, text: "get_" + sec1303 + "_value(", want: "cut-call"},
		{name: "camel call cut at its first argument", line: key + ` = getStoredValue("db")`, text: "getStoredValue(", want: "cut-call"},
		{name: "call cut at a single quote", line: key + " = get_stored_value('db')", text: "get_stored_value(", want: "cut-call"},
		{name: "the same bytes in quotes", line: key + ` = "get_stored_value("`, text: "get_stored_value(", want: ""},
		{name: "callee of one word", line: key + ` = input("Enter: ")`, text: "input(", want: ""},
		{name: "call with an identifier argument", line: key + " = get_stored_value(name)", text: "get_stored_value(", want: ""},
		{name: "name and a parenthesis at the end of the line", line: key + " = hunter_two(", text: "hunter_two(", want: ""},
		{name: "callee that starts with a capital", line: key + ` = Get_Stored("db")`, text: "Get_Stored(", want: ""},
		{name: "callee with a digit", line: key + ` = get_stored2("db")`, text: "get_stored2(", want: ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ruleOf1303(c.line, c.text, c.govKey, true); got != c.want {
				t.Errorf("line %q, value %q: rule %q, want %q", c.line, c.text, got, c.want)
			}
		})
	}
}

// The cut call is code, and is not judged where the #753 gate decides from the lexer; the other
// shapes of this round are text in every file.
func TestMoreValuesInAGatedSource(t *testing.T) {
	key := join1303("pass", "word")
	if got := ruleOf1303(key+` = get_stored_value("db")`, "get_stored_value(", "", false); got != "" {
		t.Errorf("a cut call in a gated source: rule %q, want none", got)
	}
	for _, c := range []struct{ line, text, want string }{
		{"k" + camelSecret + `="AWS4$` + awsName + `"`, "AWS4$" + awsName, "literal-before-reference"},
		{"URL=https://$" + apiKeyName + ":@api.example.com", "@api.example.com", "url-host"},
		{key + ": '%env(APP_VALUE)%'", "%env(APP_VALUE)%", "single-reference"},
	} {
		if got := ruleOf1303(c.line, c.text, "", false); got != c.want {
			t.Errorf("%q in a gated source: rule %q, want %q", c.text, got, c.want)
		}
	}
}

// What a key holds, for the keys this round adds and their neighbours.
func TestReferenceKeyOfASecretThatHolds(t *testing.T) {
	for _, c := range []struct {
		key  string
		want referenceKeyKind
	}{
		{"initScripts" + camelSecret, namesASecret},
		{"initdbScripts" + camelSecret, namesASecret},
		{"startdbScripts" + camelSecret, namesASecret},
		{"INIT_SCRIPTS_" + upSec1303, namesASecret},
		{"certificates" + camelSecret, namesASecret},
		{"tls.certificates" + camelSecret + "s", namesASecret},
		{"extraEnvVars" + camelSecret, namesASecret},
		{"script" + camelSecret, notAReferenceKey},
		{"certificate" + camelSecret, notAReferenceKey},
		{"var" + camelSecret, notAReferenceKey},
		{"passwords" + camelSecret, notAReferenceKey},
		{"jks" + camelSecret, notAReferenceKey},
		{"manuscripts" + camelSecret, notAReferenceKey},
		{"scripts", notAReferenceKey},
		{"scripts" + camelSecret + "Value", notAReferenceKey},
		{"scripts_" + sec1303 + "_" + kw1303, notAReferenceKey},
	} {
		if got := referenceKey(normalizeKey(c.key), splitKeyWords(c.key)); got != c.want {
			t.Errorf("%q: kind %d, want %d", c.key, got, c.want)
		}
	}
}

// The walks of this round are bounded and stay on the line: every span of lines that hold the new
// shapes is judged, as TestNotACredentialNeverReadsOutsideTheLine does for the first round.
func TestMoreValuesNeverReadOutsideTheLine(t *testing.T) {
	lines := []string{
		"u=https://$A_KEY:@h.example/v1", "://:@h", ":@", "@", "a://b:@", "x=arn:aws:s3:::secret:b", "arn:aws:iam::1:", "arn:",
		`k="AWS4$A_NAME" x$(cat a) y$(cat `, "p$", "$", `q = get_a_value("x") get_b_value(`, "f(", "<password> <KEY> <>", "%env(A)% os.environ/A",
	}
	for _, line := range lines {
		for s := 0; s <= len(line); s++ {
			for e := s; e <= len(line); e++ {
				for _, expressions := range []bool{true, false} {
					cand := scopedCandidate{candidate: candidate{text: line[s:e], start: s, end: e, gateable: true}}
					var shapes lineShapes
					notACredential(cand, line, "", expressions, &shapes)
				}
			}
		}
	}
}

// End to end, as the files of the public repositories write them: nothing is reported for the shapes,
// and the literal beside each of them is.
func TestMoreValuesEndToEnd(t *testing.T) {
	key := join1303("pass", "word")
	upKey := strings.ToUpper(key)
	rows := []struct {
		name, path, content string
		want                []string
	}{
		{"script", "dns_x.sh", "#!/bin/sh\nset -e\ncd /srv/app\n" +
			`X_API_URL="https://$X_` + apiKeyName + `:@api.example.net/v1"` + "\n" +
			"k" + camelSecret + `="AWS4$` + awsName + `"` + "\n" +
			"ARGO_" + upTok1303 + `="Bearer $(kubectl get x $NAME -o=jsonpath='{.data.y}' | base64 -d)"` + "\n" +
			"DB_" + upKey + `="hunter22$SUFFIX_NAME"` + "\n" +
			"API_" + upTok1303 + `="x$(echo ` + gen1303 + `)"` + "\n" +
			"./run\n",
			[]string{"hunter22$SUFFIX_NAME", "x$(echo " + gen1303 + ")"}},
		{"task definition", "task.json", "{\n  \"secrets\": [\n    {\n      \"name\": \"DB\",\n" +
			`      "valueFrom": "arn:aws:secretsmanager:REGION:ACCOUNT_ID:` + sec1303 + `:shop/db_` + key + `"` + "\n    }\n  ]\n}\n", nil},
		{"code in a config map", "configmap.yaml", "data:\n  config.py: |\n" +
			"    db_" + key + " = get_" + sec1303 + `_value("hub.db.` + key + `", None)` + "\n" +
			"    c.Hub.cookie_" + sec1303 + " = get_" + sec1303 + `_value("hub.cookie")` + "\n", nil},
		{"lookups", "config.yaml", "model_list:\n  - model_name: x\n    litellm_params:\n" +
			"      api_" + kw1303 + ": os.environ/OPENAI_" + apiKeyName + "\n" +
			"framework:\n  " + sec1303 + ": '%env(APP_" + upSec1303 + ")%'\n" +
			"other:\n  api_" + kw1303 + ": os.environ/" + gen1303 + "\n",
			[]string{"os.environ/" + gen1303}},
		{"chart values", "values.yaml", "initdbScripts" + camelSecret + ": init-scripts-" + sec1303 + "\n" +
			"startdbScripts" + camelSecret + ": start-scripts-" + sec1303 + "\n" +
			"security:\n  elastic" + strings.ToUpper(key[:1]) + key[1:] + `: "<` + upKey + `>"` + "\n" +
			"auth:\n  client" + camelSecret + ": " + weakClient + "\n",
			[]string{weakClient}},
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
