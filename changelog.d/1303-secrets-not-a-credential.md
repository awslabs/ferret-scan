### 🐛 Bug Fixes

- **secrets (values that are not a credential):** the SECRETS check no longer reports a value that
  only points at a credential, hides one or names one. A template action
  (`password: {{ .Values.smtp.password | b64enc }}`, `{% ... %}`, `<% ... %>`), ciphertext
  (`ENC(...)`, `ENC[AES256_GCM,...`, `vault:v1:...`, `{cipher}...`, a KMS blob), a pointer into a
  secret store (`ref+vault://...`, `op://...`, `vault:secret/data/db#key`), a value that is one
  reference and nothing else (`$NAME`, `${NAME}`, `%NAME%`, and a `$(...)` whose value is not in the
  file, such as `$(mktemp)` or `$(vault read -field=password secret/db)`), a name
  (`existingSecret: name-of-existing-secret`, `tlsSecret: my-tls-secret`,
  `keystorePasswordSecretKey: keystore-password`,
  `KAFKA_SSL_KEYSTORE_CREDENTIALS: 'kafka_keystore_creds'`, `- db-password` under `secrets:`,
  `YOUR_APP_SECRET`, `/etc/kafka/secrets`, an OAuth `urn:`, `<my-registration-token>`, a
  package-signing key's fingerprint under `key`) and a piece of code the cut left behind
  (`substr($0`, `RLENGTH)`) now report nothing, where each was
  `API_KEY_OR_SECRET`, most at 100 HIGH. The published hook exited 1 on a Helm chart, a Spring
  `application.properties` or a Compose file that holds no credential, and `--enable-redaction` broke
  the copy of a template (the action became `{[API_KEY_OR_SECRET-REDACTED] }}`); the copy now keeps the
  template and masks only the literals beside it. On 7,188 configuration files, scripts and
  Dockerfiles from 25 public repositories, 996 findings go (727 HIGH, 269 MEDIUM), none of them a
  credential, HIGH findings fall from 994 to 267, and 595 files stop being blocked by the published
  hook's arguments. Reported as before: a one-word string literal that is the value of an action
  (`{{ "word" | b64enc }}`, `default "word"`), a literal beside a template action or a reference, a
  weak or sample secret such as `my-secret-token` or `super-secret-key` under a key that holds the
  secret (`password`, `secret`, `client_secret`, `clientSecret`, `JWT_SECRET`, `SECRET_KEY`,
  `credentials`), a random value under `existingSecret:`, a command substitution that carries the
  value (`"$(echo Zx8nB3vM1qW5eR7t)"`, `"$(printf '%s' 'Lm4kJ9hG2fD6sA8p')"`,
  `"$(echo "admin:hunter2" | base64)"`), a generated-looking word anywhere in a template action, and
  a value that starts with one of these shapes and runs on through a glued `#`
  ([#1303](https://github.com/awslabs/ferret-scan/issues/1303)).
  ⚠ A real password that has one of these shapes is no longer reported: one that starts with `ENC(` and
  ends with `)`, an upper-case password made of two or more words of letters joined by `_`, a lower-case
  passphrase of words that holds a word such as `secret` or `token` under `existingSecret`,
  `tlsSecret` or a `...PasswordSecretKey`, or as a list item under `secrets:`, a `vault:v1:` body, 40
  upper-case hex digits under `key`. A
  suppression rule written for one of the findings that go is no longer needed, and none is
  rewritten. Not changed: PEM blocks, a certificate, a dotted key whose value is a name (the
  `c.KubeSpawner.image_pull_secrets` line of a JupyterHub configuration), and
  `chpst -u user:group:...`.
