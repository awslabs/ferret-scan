### 🐛 Bug Fixes

- **secrets (seven more values that are not a credential):** these are no longer reported
  ([#1303](https://github.com/awslabs/ferret-scan/issues/1303)), each one found in a file of a
  public repository, most of them at HIGH. The host of a URL whose user is a reference and whose
  password is empty (`https://$API_KEY:@api.example.com/v1` gave `@api.example.com/v1`). A reference
  after a literal of fewer than eight bytes, the shortest value the check reports
  (`kSecret="AWS4$AWS_SECRET_ACCESS_KEY"`, `TOKEN="Bearer $(kubectl get secret ...)"`). An ARN, and
  the part of one after the word `secret`
  (`arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf` gave `prod/db-AbCdEf`). A
  tool's own lookup of an environment variable (Symfony's `%env(APP_SECRET)%`, LiteLLM's
  `os.environ/OPENAI_API_KEY`). The name of a Kubernetes Secret under a key that says what the
  Secret holds (`initScriptsSecret`, `certificatesSecret`, `extraEnvVarsSecret`). One secret word in
  angle brackets (`<PASSWORD>`). A call cut at the quote of its first argument (`get_secret_value(`
  of `db_password = get_secret_value("hub.db.password")`). The literal beside each shape is
  reported as before: a literal of eight bytes or more before a reference (`hunter22$SUFFIX_NAME`),
  a command that carries the value (`x$(echo <value>)`), a lookup of a generated-looking word, a
  weak secret under a key that holds the secret (`my-client-secret` under `clientSecret`),
  `<secretvalue>`, and the bytes of a call inside quotes. On 8,476 files of 25 public repositories
  18 findings are no longer reported, 16 of them HIGH, and no other finding changes; on a private
  corpus 21, every one the part of an ARN. Five of the 18 are the values that are no credential
  which the plain `KEY=value` change of this release
  ([#1280](https://github.com/awslabs/ferret-scan/issues/1280)) raised to HIGH.
  ⚠ Each rule gives up a real credential that has its shape: a password of fewer than eight bytes
  followed by `$` and an upper-case name of two or more words (`Pass$MY_WORD`) or by `$(`, a command
  word and a blank; a password written in the same word as the head of an ARN; an unquoted password
  that is two or more words in snake or camel case and a `(`, with a quote right after it; and a
  password that is one secret word between angle brackets.
