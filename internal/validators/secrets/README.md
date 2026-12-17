# Enhanced Secrets Validator

The Enhanced Secrets Validator detects API keys, tokens, passwords, and other sensitive credentials using advanced techniques inspired by the [detect-secrets](https://github.com/Yelp/detect-secrets) project, enhanced with context analysis, environment detection, and intelligent pattern learning.

## Advanced Detection Methods

### 1. High Entropy String Analysis with Statistical Validation

Uses Shannon entropy to identify random-looking strings that are likely to be cryptographic material:

- **Base64 strings**: Entropy threshold 4.5, minimum 20 characters
- **Hex strings**: Entropy threshold 3.0, minimum 16 characters
- **Statistical validation**: Analyzes character distribution patterns
- **Context-aware entropy**: Adjusts thresholds based on document context
- **Admitted characters**: a quoted value is a base64 candidate when every byte is a letter, a
  digit or one of `+ / = \ _ -`. Until #881 the class was built with `regexp.QuoteMeta` alone,
  whose `\-_` became the range `\`..`_`: `]` and `^` were admitted and `-` was not, so no quoted
  value with a hyphen (base64url, a JWK member, `sk-ant-...`) was ever scored. `\` stays, for the
  escaped notebook cell `api_key=\"...\"`; `.` stays out.
- **Integrity digests are skipped**: a value that is wholly `sha1-`, `sha256-`, `sha384-` or
  `sha512-` and standard base64 decoding to exactly that digest's length (28, 44, 64 or 88
  characters) is a Subresource Integrity or CSP hash source -- lockfile `"integrity"`, nix
  `"narHash"`, `<script integrity>`, `'sha256-...'` -- and is not scored. The test reads the value
  only, never the line or the file name, so it cannot be reached by relabelling a credential, and
  it is not configurable. It hides nothing reported before #881: with `-` out of the class no such
  value could reach the entropy path.

### 2. Enhanced Keyword Pattern Matching

Searches for common secret keywords followed by values with context understanding:

```text
api_key = "sk_live_51H7qYKJ2eZvKYlo2C8nKqp6"
"password": "super_secret_password_123"
auth_token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
```

### 3. Environment Detection & Context Analysis 🚀

**Automatic Environment Recognition:**

- **Development Environment**: Detects dev/staging keywords, applies -15% confidence penalty
- **Production Environment**: Identifies prod/live keywords, applies +10% confidence boost
- **Test Environment**: Recognizes test patterns, applies -25% confidence penalty

**Domain-Specific Intelligence:**

- **Financial Domain**: +12% confidence boost for API keys (higher likelihood)
- **Healthcare Domain**: Variable adjustments based on secret type
- **Document Type Analysis**: Configuration files (+15%), Code files (+8%), JSON/YAML (+12%)

### 4. Global Test Pattern Database

**Comprehensive Test Secret Detection:**

- 16+ common test patterns: `test_api_key_here`, `your_api_key_here`, `example_secret_key`
- Pattern variations: `abcdef123456789`, `xxxxxxxxxxxxxxxx`, `replace_with_actual`
- Documentation patterns: `tutorial_secret`, `readme_example`, `documentation_key`
- **Impact**: -35% confidence penalty for matches

## Supported Secret Types

The validator now identifies specific secret types and displays them in the TYPE column for better categorization:

### **Cryptographic Keys (High Confidence: 95-96%)**

The validator detects various cryptographic key formats:

- **SSH_PRIVATE_KEY** - SSH private key detection
- **CERTIFICATE** - Certificate and private key detection
- **PGP_PRIVATE_KEY** - PGP private key detection

### **Cloud Provider API Keys (High Confidence: 94-95%)**

- **AWS_ACCESS_KEY** - `AKIA[0-9A-Z]{16}` and `ASIA[0-9A-Z]{16}` (Amazon Web Services; the vendor fixes the length, so the 20-byte window is the key). `ASIA` is a temporary (STS) key ID, reported with `aws_key_kind: temporary` and scored by what is beside it (#881): HIGH when a secret access key or session token value sits on the same or an adjacent line, at most 55 (LOW) otherwise, bare or under its own label, because a CloudTrail export carries one on every row with neither. `AIDA`, `AROA`, `ANPA` and the other IAM unique IDs name users, roles and policies, not keys, and are not reported.
- **GOOGLE_CLOUD_API_KEY** - `AIza[0-9A-Za-z_-]{35}` (Google Cloud Platform; fixed length)

### **Development Platform Tokens (High Confidence: 92-94%)**

- **GITHUB_TOKEN** - `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 characters (fixed length); `github_pat_` fine-grained tokens, at least 40 of `[a-zA-Z0-9_]` holding a digit or an upper-case letter (GitHub publishes the prefix, not a length)
- **GITLAB_TOKEN** - `glpat-` + at least 20 of `[a-zA-Z0-9_-]`, to the end of the run, then optionally the routable-token suffix `.vv.lliiiiiii` (GitLab publishes no length: a routable token's payload is 27 to 300 characters). The other twelve prefixes of GitLab's token table (`gloas-`, `gldt-`, `glrt-`, `glrtr-`, `glcbt-`, `glptt-`, `glft-`, `glimt-`, `glagent-`, `glwt-`, `glsoat-`, `glffct-`) + at least 20 of the same set, with a digit or an upper-case letter in the body (`glft-feed-token-goes-here` is a slug, not a token)
- **DOCKER_TOKEN** - `dckr_pat_[a-zA-Z0-9_-]{36}` (Docker Hub Personal Access Tokens; Docker publishes no format, the window is kept as is)
- **SLACK_TOKEN** - `xoxb-` (11 to 13 digit ids), `xoxp-` (3 to 13 digit ids, so Slack's own `xoxp-111-222-333-…` example reads) or `xapp-1-…` + the digit groups, then the final `-` section taken whole, at least 24 or 32 characters (Slack: "the final section is the secret")
- **API_KEY_OR_SECRET** (no type of their own) - Hugging Face `hf_` + at least 30 of `[a-zA-Z0-9]`, and Anthropic `sk-ant-api03-` / `sk-ant-admin01-` + at least 80 of `[a-zA-Z0-9_-]`, each with a digit or an upper-case letter in the body, base score 92

### **Payment Processing Keys (High Confidence: 95%)**

- **STRIPE_API_KEY** - `sk_live_`, `pk_live_`, `rk_live_`, `sk_test_`, `pk_test_`, `rk_test_` + at least 24 of `[0-9a-zA-Z]`, to the end of the run (Stripe documents prefixes only)

These families are one table, `providerRules` in `provider_rules.go` (13 rows), from which the
regexes, the type predicates, the line pre-check and the `--help` text are all derived; a test
fails on a provider literal written anywhere else. Each row's Go comment cites the vendor page that
publishes its prefix; no vendor publishes a body length for the rows without a fixed one, so those rows
take a conservative minimum and say so. A token with one of these prefixes is reported bare, in prose,
after `x-api-key:` or `Authorization: Bearer`, under a neutral JSON key or `cfg = "…"`, with no keyword on
its line (#881). The prefixes with no published source (`npm_`, `api_org_`, `sk-proj-`, `sk-svcacct-`) have no row. Rows with a vendor-fixed length report the
window; rows without one report the whole run, because a token reported as its first N bytes is
redacted as its first N bytes and the rest is left in the clear (#769: 75 of a 107-byte Stripe
key, under every strategy). Two tokens glued together are split where the second one's prefix
begins; a Stripe prefix glued to a word on its left with no digit in the body
(`task_live_RefreshInterval`) is an identifier, not a key, and is not reported.

### **Authentication Tokens (High Confidence: 92%)**

- **JWT_TOKEN** - `eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*` (JSON Web Tokens)

### **Generic Secrets (Medium-High Confidence: 60-85%)**

- **API Keys** - Keyword patterns like `api_key = "value"`
- **Passwords** - Password fields like `"password": "value"`
- **Tokens** - Authentication tokens with keyword patterns
- **High Entropy Strings** - Base64 (4.5+ entropy, 20+ chars) and Hex (3.0+ entropy, 16+ chars)
- **Credentials in URIs** - The password in `scheme://user:password@host`, or a token-shaped user name in `https://token@host`, with no keyword needed (see [Credentials in URIs](#credentials-in-uris))

## Detection Capabilities

### High Entropy Detection

- **Shannon Entropy Calculation**: Measures randomness in character distribution
- **Charset-Specific Analysis**: Different thresholds for base64 vs hex strings
- **Length Filtering**: Minimum lengths to reduce false positives
- **Quote Detection**: Focuses on quoted strings to reduce noise

### Keyword Pattern Detection

- **Assignment Patterns**: `keyword = "value"`
- **JSON/YAML Patterns**: `"keyword": "value"`
- **Case Insensitive**: Matches regardless of case
- **Flexible Separators**: Handles various assignment operators
- **Kebab-case keys**: a multi-word stem matches with no separator, an underscore or a dash
  (`apikey`, `api_key`, `api-key`), in every pattern built from it, and a quoted JSON or dict key
  may carry the HTTP custom-header prefix `x-` (`"x-api-key": "..."`, `{'X-Api-Key': '...'}`).
  The dash spelling reports exactly what the underscore spelling reports (#764).
- **Joined stems corroborate**: the spelling with no separator (`apikey`, `authkey`,
  `servicekey`, `accountkey`, `dbkey`, `databasekey`, `privkey`, `privatekey`, `clientkey`,
  `accesskey`, `secretaccesskey`, `secretkey`, `accesstoken`, any case) corroborates the values on
  its line as the positive keywords do, so `apikey=<v>` scores as `api_key=<v>` (#881). The words
  are derived from the stem lists, not listed by hand. Until #881 these lines matched a pattern and
  were then held under the reporting threshold as uncorroborated, so `apikey: <v>` reported nothing
  and `apikey = "<v>"` reported 55. A rooted value holding a `.` (`/`, `./`, `../`, `~/` or a drive
  letter: certbot's `privkey = /etc/letsencrypt/live/<host>/privkey.pem`) does not take this lift,
  and reports exactly as before; `.` is in no base64 or hex alphabet, so no such value is a base64
  or hex secret.
- **Masked values are not secrets**: an unquoted value that is only `*` (this tool's own
  redaction, #522), or a provider prefix from the grammar table followed by at least 8 `*` and
  nothing else (`gho_` and 36 `*`, the way several tools print a token in a log, #807), is no
  candidate. `gho_****abcd****` keeps real characters and is still reported.

### Credentials in URIs

A password in URI user info (RFC 3986 §3.2.1) is how `DATABASE_URL`, broker,
proxy and registry URLs and JDBC DSNs carry a credential, and it has no key
stem, no provider prefix and no quotes of its own:

```text
DATABASE_URL=postgresql://app_user:<password>@db1.internal:5432/appdb
spring.datasource.url=jdbc:mysql://app_user:<password>@db1.internal:3306/shop
git clone https://<token>@git.internal/orders/app.git
```

Before #766 none of these reported anything. A separate source,
`findURIUserinfo` (`uri_userinfo.go`), now parses the authority of every URI
on the line and reports the password, exactly as written (percent-encoding
included, so a redacted URI still parses), with `detection_method:
uri_userinfo` and the type `getSecretType` gives the value (a GitHub token
stays `GITHUB_TOKEN`). It runs on every line holding `://` and `@`, outside the
line pre-check, and is never gated by the source-code lexer.

**The grammar.** Hand-written rather than `net/url`, which reads
`jdbc:postgresql://…` as an opaque URI with no user, rejects MongoDB's comma
host list, and quotes the whole raw URI (password included) in its errors.

| step | rule |
|---|---|
| scheme | any `ALPHA *( ALPHA / DIGIT / + / - / . )` before `://`; `jdbc:mysql://` reads as `mysql` |
| authority | runs to the first `/ ? #`, whitespace, quote, backtick, `<`, `>` or `\`, then loses any trailing `, ; . ! ) ] }` (never an IP literal's `]`) |
| `@` | the authority is split at its LAST `@`, as `net/url` and WHATWG split it, so an `@` in a path or query is never in it |
| user info | unreserved, percent-encoded, sub-delims, `:` and `@` only, so `${X}`, double-brace templates, `<password>`, `%s` and `%(pw)s` fail by grammar |
| host | one or more of a host name, IPv4 address or `[IP literal]`, each with an optional `:port`, separated by `,` |
| password | everything after the first `:`; an empty one is no candidate |
| user name only | a candidate only when shaped like a token: 20+ bytes, letters and digits only and both present, 3.5+ bits of entropy per byte (`git@`, `alice@` stay silent) |

**What the value decides.** Every disposition reads only the value's own bytes,
never the key, scheme or host, all of which the author of the line controls:

| value | disposition |
|---|---|
| the whole value is `$NAME` or `$(…)`, or only `*`, or a provider prefix and then at least 8 `*` and nothing else (#807) | no candidate |
| default vocabulary (`password`, `passwd`, `pass`, `pwd`, `secret`, `guest`, `postgres`, `root`, `admin`, `changeme`, `user`, `username`, `default`, `test`, `example`, `demo`, any case), or the user name repeated | **LOW**, at most 55 |
| rejected by `plausibleUnquotedSecret` (shorter than 8, all-lowercase or sentence-case (`Checklist`) under 16, digits only, a UUID) or `shoutySentinel` (`REDACTED`, `CHANGEME`) | **LOW**, at most 55 |
| anything else | scored like any other candidate |

A LOW finding is kept, not dropped: `postgres:postgres` can be the real
password of a real database, and only a reported value is redacted. Its 55 is
published as `confidence_ceiling`, so the document bridge's context adjustment
cannot lift it into MEDIUM. A scored candidate is exempt from the M24 cap and
from the unlabelled-hex ceiling below (the URI grammar is its corroboration, so
a hex password such as `openssl rand -hex 16` prints scores like any other,
#808) and from nothing else: its threshold is 50,
and the test/dev, shell-variable, global-test-pattern and generic-boost
adjustments apply to it as to every other candidate.

**Additive.** The source runs after every other path has reported and merged.
A password whose span equals or lies inside a span already reported keeps that
finding and adds nothing: `DB_PASSWORD=<uri>` still reports the whole URI, and
`https://x-access-token:<token>@host` still reports the `token:` stem's wider
span. No existing finding's type, text, line, context or confidence changes, so
every existing suppression rule still matches.

**Recall cost.** An unencoded `/`, `?` or `#` in a password ends the authority
there, as it does for every URI parser, and that URI reports nothing. Not in
scope: Oracle's `user/pass@host` (not URI syntax), `.netrc`, `curl -u`,
`.pgpass` and command-line flags.

### Unquoted assignments in source code

The keyword path also matches assignments whose value is **not** quoted —
`password=Sup3rS3cret`, `token: abc123XYZ`, a list tail, a YAML block-sequence
item. In `.env`, shell `export`, Dockerfile `ENV`, ini and unquoted YAML that is
the literal value. In an expression language it is not: a string has to be
quoted, so an unquoted right-hand side in code is an identifier, a member
access, a call or a type. `secret = config.secret_key` in Python and
`password: this.form.value.password` in TypeScript reported HIGH 100 before
this gate existed (#753).

**The rule.** An unquoted-family candidate is dropped only when all four hold:

1. the file's extension is in the table below and the gate is active for the
   file (see *Fail-open* below);
2. the candidate's **value start** lies in CODE position, i.e. outside every
   string (delimiters included), comment, docstring, regex literal and heredoc
   body;
3. no byte of the captured value is the **text of a backtick string** — a
   JavaScript template segment or a Go raw string. A capture that starts in
   code can run into one (`atob(`…`)`, `strings.TrimSpace(`…`)`,
   `` `${PREFIX}…` ``) and then it carries a literal the lexer itself
   classified, so it is kept, exactly as on `main`. For the unquoted and plural
   patterns a backtick string is the only kind there is to run into, because
   their value class stops at `'` and `"`. A collection or list-tail element
   can also run into a quoted string, and that still drops (see *Residual
   loss* below); and
4. the value is not a literal token: a hex literal (`0x` followed by 8 or more
   hex digits), or — in Python and HCL, where a backtick opens no string — a
   backtick-delimited value that closes before any `${`.

The value start is the anchor, not the keyword. In
`password = os.getenv(DB_PASSWORD_ENV, "<value>")` the unquoted capture
`os.getenv(DB_PASSWORD_ENV` starts in code and is dropped, while the list-tail
candidate that starts at the fallback's opening quote is kept, because a
hard-coded fallback is still a credential. A quoted element of a collection
after a code-position head works the same way. (With a **quoted** env-var name,
`os.getenv("DB_PASSWORD", "<value>")`, the unquoted capture stops at the first
quote, so no keyword candidate reaches the fallback at all — on `main` or here.
Only the ungated entropy path reports it, and only at 20+ characters above its
entropy floor. The gate neither causes nor closes that gap.)

A template literal whose first byte after the backtick is `${` counts as code
at that backtick, because the value captured from there starts with an
interpolated expression. With literal text before the first `${` the backtick
stays literal, like the opening quote of `"<value>" + suffix`. Either way the
template's text segments are backtick text (condition 3), so a credential
written inside them keeps reporting.

Only the unquoted family is gated. It covers the unquoted and plural unquoted
patterns, the collection and list-tail paths, and block-sequence items. Quoted
keyword patterns, provider literals (`AKIA…`, `ghp_…`), the entropy path,
PEM blocks and the AWS secret-key path are never gated. A gateable candidate
that the entropy path, a quoted pattern, a provider literal or the AWS
secret-key path claims on **exactly the same span** is not gated either:
dropping it would remove nothing, but the AWS path's same-span merge takes the
highest confidence any candidate on the span reached, so gating the twin would
lower what that span reports (an unquoted 40-character AWS secret in code would
go from 100 to 95). The gate runs before the same-span dedupe, so a quoted or
entropy twin survives. No
value shape is consulted, so the gate is justified by the grammar alone.
Relabelling or reshaping a credential cannot hide it.

| Language | Extensions | Literal syntax the lexer reads |
|---|---|---|
| Python | `.py` `.pyi` `.pyw` | `#` comments; `'…'` and `"…"` with escapes and backslash-newline continuation; triple-quoted strings and docstrings; `r b f u t rb br fr rf tr rt` prefixes in any case. A raw prefix changes what a backslash means, not where the string ends, so boundaries match Python's own tokenizer. An f-string or t-string is literal as a whole, but its replacement fields are lexed as code, so a PEP 701 (3.12+) field holding a string in the f-string's own quote — `f"{d["k"]}"` — does not end the f-string early. A `:` at bracket depth 0 starts the format spec, which is text again. |
| JavaScript | `.js` `.mjs` `.cjs` | `//` and `/* */`; `'…'` and `"…"` with escapes and continuation; backtick templates across lines with `${ … }` read as code, including nested templates and braces; regex literals by the previous-significant-byte heuristic, judged across newlines and comments, since JavaScript inserts no semicolon before a `/`; a `)` reads as the end of an operand unless it closes an `if`/`for`/`while`/`with` header, after which a `/` starts the body and is a regex (a `for await (…)` header is not tracked and keeps the division reading). A JSX element in code position fails the file open (below). |
| TypeScript | `.ts` `.mts` `.cts` | The same lexer, with two differences. TypeScript accepts JSX only in `.tsx`, so `<T` at an expression start is a type parameter list or an assertion, not a tag, and does not fail the file open. A `!` straight after an identifier, `)` or `]` is the non-null assertion, which ends the operand, so in `done! / total; // …` the `/` is a division and the comment stays a comment. Only the byte before the `!` is read, so `a!! / b` and `a ! / b` keep the regex reading. |
| Go | `.go` | `//` and `/* */`; `"…"` with escapes; `'…'` runes; backtick raw strings across lines. |
| Terraform / HCL | `.tf` `.tfvars` `.hcl` | `#`, `//` and `/* */`; `"…"` with `${ }` and `%{ }` read as code (`$${` and `%%{` are literal); `<<EOT` and `<<-EOT` heredoc bodies. |

`.jsx` and `.tsx` are deliberately absent. JSX text between tags is neither code
nor a JS string, and the lexer does not model it. JSX is just as common in `.js`
files — Create React App, Next.js pages and React Native all default to `.js` —
so there a JSX element in code position fails the gate open for the whole file,
which makes it behave exactly as if it were named `.jsx`. Other languages are
added by measurement. A missing entry keeps today's behaviour, which is the
safe direction.

**Fail-open.** The lexer makes one pass over the whole file, in linear time.
If it cannot vouch for its own state, the gate is disabled for that file and
the file behaves exactly as it did before the gate. That happens when:

- the file ends inside anything but code: an unclosed block comment,
  triple-quoted string, template, raw string, heredoc or interpolation;
- a single-line string reaches the end of its line unterminated and without a
  continuation backslash. That is a syntax error in all five grammars, so
  either the lexer is wrong about the file or the file is not what its
  extension says. A JS regex literal that does not close on its line, and an
  f-string whose own quote or a newline turns up in a format spec, are treated
  the same way;
- template or interpolation nesting is unbalanced, or deeper than 256;
- a JSX element stands in code position: a closing tag (`</Name`, `</>`) in any
  of the six JS/TS extensions — in a `.ts` file that means the bytes are not
  TypeScript at all, for instance a Qt Linguist `.ts` translation file — or, in
  `.js`/`.mjs`/`.cjs` only, an opening tag (`<Name`, `<>`) where an operand is
  expected, which catches a closing tag the lexer cannot see because a `//` in
  the JSX text hides it;
- a typographic quote stands in code position: any rune other than `"` and `'`
  with the Unicode `Quotation_Mark` property or in the quote punctuation
  categories `Pi` and `Pf` (`“` `”` `‘` `’` `„` `«` `»` `‹` `›` `＂` `＇` `「`
  `」` `『` `』` …), or a Windows-1252 smart quote, whether it arrives
  Latin-1-transcoded (`U+0093`, from a file or `--stdin`) or as the raw byte
  (`0x93`, from `ScanText`). No grammar here accepts one there — Python, node,
  `gofmt` and `terraform fmt` each reject it — so the file is not valid source,
  typically a credential pasted from a page, a chat or a word processor, and the
  lexer cannot know where the author meant the string to be;
- any other non-ASCII punctuation or symbol stands in code position — a prime
  (`′` `″`), a dingbat ornament (`❝` `❞`), a dash, a math or currency sign, an
  emoji — for the same reason. Excluded are the runes these grammars accept in
  identifiers: connector punctuation (`‿`) and Unicode's `Other_ID_Start` and
  `Other_ID_Continue` (`℘` `℮` `·` `・`), pinned by
  `TestLexNonASCIICodeDoesNotFailOpen`. On the corpus below this changed no
  finding;
- the replacement character `U+FFFD` stands in code position. It replaces a
  byte a decoder could not read — `Redact` turns every invalid UTF-8 sequence
  into one before the gate runs, a raw Windows-1252 quote included — so the
  lexer cannot know whether that byte was a quote; or
- the content is larger than 100 MB, the most this validator is handed in one
  piece (`router.MaxFileSize`).

Measured on 58,055 public source files, the gate failed open on 0 of 21,538
Python files, 20 of 31,303 JS/TS files (0.06%), 0 of 3,714 Go files and 1 of
1,500 HCL files (0.07%, a deliberately broken test fixture). All 20 JS/TS
fail-opens are `.js` files holding JSX (semgrep test fixtures: 18 parse as
JSX with `acorn-jsx`, the other 2 are TSX written into `.js`), and none is
TypeScript. No file failed open on a typographic quote. Over a wider set of
the same public sources (65,710 content-distinct gated files, Go's own
toolchain sources included) the lexer fails open on two more: a Go toolchain
test fixture that uses `«` `»` as range markers, which gives 0 findings either
way, and a gzip file named `.py` (a bandit test fixture), which the CLI does
not scan as text at all.

**Channels.** The file type comes from the name on every channel: a CLI path,
`--stdin-name`, a `pkg/scan` `ScanFile` path, and a `ScanText` or `Redact`
label. `--stdin-name app.ts` and a `ScanText` label `app.ts` are gated exactly
like a file called `app.ts`. With no extension there is no gate: `<stdin>`,
`<text>`, `<request>`, `clipboard`. An unlisted extension is not gated either:
`.docx`, `.env.example`, `x.ts.txt`. Without a file type, `token: AuthToken` is
as likely to be a YAML value as a TypeScript type, so untyped input keeps
reporting it.

**The accepted loss.** A bare credential pasted unquoted in code position is
no longer reported, e.g. `API_KEY = Xk9…` in a `.py`. It is not a string in
these languages and the program would not run. Telling it apart from an
identifier would need a guess at the value, the kind of value-shape veto this
gate avoids. Because it is not reported, it is not redacted either, and a
redacted copy of that file still contains it. The loss is pinned by
`TestSourceGateAcceptedLossIsPinned`.

**Residual loss.** A collection or list-tail element that starts in code and
runs into a quoted string drops with its head: in
`token = first_token_value, decode("<value>")` neither `first_token_value` nor
`decode("<value>")` is reported, and the quoted value is found only if a
never-gated path finds it on its own (the entropy path can, from 20
characters up). Counting
quoted-string text the way backtick text is counted would keep it, but on the
measured corpus it also kept 35,974 more JS/TS findings, every one on a
minified line of 200 or more characters (`HZ="X-Amzn-Bedrock-…"`), and 5 in
Python. The shape is pinned by `TestSourceGateKeepIsScopedToBacktickText`.

**Residual false positives.** Docstrings and comments are literal text, so a
keyword inside one still reports. The common case is a Sphinx field,
`:type token: RequestToken`: 36 findings in the measured Python corpus, about
250 in the larger corpus #753 measured. A follow-up can key on Sphinx field
syntax, which is a docstring-grammar marker rather than a guess at the value.

**Measured** with the CLI on 58,055 content-deduplicated public source files
(CPython 3.10 stdlib, Homebrew Python 3.14 site-packages, global npm packages,
this repository's Go module dependencies, ASH, the pre-commit cache):

| | before | after | removed |
|---|---|---|---|
| Python | 3,403 (HIGH 631) | 1,796 (HIGH 131) | 1,607 |
| JS/TS | 134,755 (HIGH 94,766) | 16,735 (HIGH 10,812) | 118,020 |
| Go | 5,693 (HIGH 519) | 5,628 (HIGH 505) | 65 |
| HCL | 197 (HIGH 27) | 94 (HIGH 10) | 103 |

Nothing was added, and every finding that survives is identical to `main`'s:
same file, line, type, text, confidence and detection method. Only
`API_KEY_OR_SECRET` findings were removed; every other type is unchanged.
Every removed value starts in code, checked against the language's own
tokenizer: Python's `tokenize`, esprima for JS/TS and `go/scanner`. The 14
Python values in Handlebars-templated files that `tokenize` rejects, and all
103 HCL removals, were read by hand. The 36,983 non-source files in the same
run (config, prose, JSX and every other type) gave identical findings. The
#753 probe of 24 everyday code lines went from 17 reported to 0.

## Password hashes and JWK private members

A stored password hash can be cracked offline, so it is reported as `API_KEY_OR_SECRET` (#902 Part C).
`password_hashes.go` reads exact, right-bounded grammars with no keyword and no quotes needed, and
scores a candidate against a threshold of 50 (its grammar is the corroboration):

| family | form |
|---|---|
| crypt(3) | `$1$` / `$apr1$` (md5crypt), `$5$` and `$6$` with an optional `rounds=`, `$2a$` / `$2b$` / `$2x$` / `$2y$` (bcrypt), `$y$` / `$gy$` (yescrypt), `$7$` (scrypt) |
| PHC and wrappers | `$argon2id$` / `$argon2i$` / `$argon2d$`, passlib `$pbkdf2…$`, Django `pbkdf2_sha1$` / `pbkdf2_sha256$` / `argon2$` / `bcrypt_sha256$` |
| directory and database | LDAP `{SSHA}` `{SSHA256}` `{SSHA512}` `{SHA}` `{SHA256}` `{SHA512}` `{SMD5}` `{MD5}`; MySQL `*` + 40 upper-case hex |
| DES crypt (13 characters, no marker) | only as field 2 of a shadow or passwd record, or of a two-field record in a file whose name contains `htpasswd`. A lock prefix `!` or `*` is outside the span and the hash is still reported; `x`, `*`, `!`, `!!` never are |

A hash is reported whatever its salt starts with: `"$6$<salt>$…"` used to read as the shell variable
`$<salt>` and be dropped, so whether a hash was reported depended on its random salt. `"$USER$HOST$SUFFIX"`
matches no grammar and is still dropped. A text that is exactly one hash scores as a specific pattern
(90 to 100, `detection_method` `password_hash`, or `password_hash_record` for a DES record).

A JSON Web Key's private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, and `k` for an `oct` key) of at least
22 base64url bytes are reported when the same JSON object has a `"kty"` of `RSA`, `EC`, `OKP` or `oct`,
pretty-printed or on one line (`detection_method` `jwk_private_member`, 87 to 97). The public members
(`n`, `e`, `x`, `y`) stay at the generic LOW 55, and a `d` in an object with no `kty` is not read. A JWK
serialised inside a JSON string (`"{\"kty\":…}"`) is not parsed.

## Values that are not credentials

The keyword paths score the right-hand side of `secret=`, `password=`, `token=` and their relatives, and
the key name supplies the corroboration. A value that carries no secret byte is therefore dropped by what
it is, not by its key (`nonLiteralValue` in `non_literal_values.go` reads only the value's own bytes, so
renaming the key cannot hide a credential with it):

- a regular expression (a backslash class escape `\b \s \d \w`, single or doubled, beside a regex operator);
- a rooted file path none of whose segments mixes upper case, lower case and digits;
- an expression: a dotted chain of identifier words (`config.secret_key`, `process.env.JWT_SECRET`), a
  dotted call (`os.getenv(DB_PASSWORD_ENV)`), a `+joinedValues[2]+` concatenation operand, or an index
  expression (`os.environ["SECRET_KEY"]`, #931);
- ferret-scan's own redaction output: `[API_KEY_OR_SECRET-REDACTED]`, the synthetic strategy's
  `[PRIVATE-KEY-REDACTED-<8 hex>]`, and a `*` mask of at least 8 stars that kept its separators
  (`****-****-****-****`);
- a provider prefix around a placeholder body: one repeated character, or words such as `not`, `fake`,
  `example`, `your`, `replace` (`xoxb-not-a-real-token-this-will-not-work`);
- prose placeholder text: three or more lower-case words joined by `-`, at least two of them marker words
  (`your-bot-token-goes-here-replace-me`, `replace-with-your-token`); one marker word in a passphrase
  (`correct-horse-battery-staple`) is still reported;
- an angle-bracket marker whose last word is a redaction verb (`<REDACTED>`, `<removed>`, `<masked>`); a
  password in brackets (`<Sup3rS3cret>`) is still reported.

In a Python, JavaScript, TypeScript, Go or HCL file the lexical gate (#753) decides whether an unquoted
value is in code, and the expression shapes are not applied on top of it to a value the gate examined.
These are drops, not demotions: nothing is reported, so nothing is redacted.

### Where an unquoted value ends

An unquoted value ends at a two-byte `\n`, `\r` or `\t` escape that is followed by the end of the capture,
another escape or a `key=` / `key:` (so `"password=x\nuser=y"` is one short value, under the 8-byte floor,
not a value that runs into the next record), and a `#` glued to the text before it opens a URL fragment
parameter like `?` and `&` (`cb#access_token=…&refresh_token=…` reports each token apart). A `#` at the
start of a line or after a space still comments the assignment out and its value is taken whole (#932).

### `# pragma: allowlist secret`

The pragma's words are not a credential label here: `secret` beside a 64-hex digest no longer corroborates
it, so a suppression file's `hash:` lines (which ferret-scan annotates with the pragma for other
scanners) read as the bare digest does, LOW 55. The pragma does **not** exempt its line: a real credential
beside it is reported exactly as without it, because an inline comment anyone can type would be an
unreviewed suppression. To accept a finding, write a suppression rule with a reason (#933).

## Confidence Scoring

### Base Confidence (85%)

Starting confidence level for detected patterns.

### Positive Factors

- **High Entropy**: +0-15% based on Shannon entropy score
- **Keyword Context**: +5-10% for relevant keywords nearby
- **Proper Format**: +0% (maintains base confidence)

### Negative Factors

- **Short Length**: -30% for strings under 8 characters
- **Common Words**: -20% for containing "password", "secret", etc.
- **Low Entropy**: -25% for entropy below threshold
- **Test Patterns**: -30% for "test", "demo", "example", etc.
- **Invalid Format**: -15% for containing spaces or tabs

### Context Analysis

- **Positive Keywords**: `api`, `key`, `secret`, `token`, `password`, `passwd`,
  `pass`, `pwd`, `passphrase`, `auth`, `credential`, `private`, `access`,
  `session`, `bearer`, `oauth`, `jwt`, `signature`, `salt`, `nonce`, `seed`,
  `entropy`, `connectionstring`
- **Negative Keywords**: `test`, `example`, `demo`, `sample`, `fake`, `mock`,
  `dummy`, `placeholder`, `template`, `default`, `null`, `empty`, `none`,
  `public`, `open`, `free`, `guest`, `anonymous`, `debug`
- **Token-boundary matching**: keywords match as whole tokens (case-insensitive)
  across `snake_case`, `SCREAMING_SNAKE`, `kebab-case`, and `camelCase`, so
  `token` matches `authToken` / `AUTH_TOKEN` / `auth-token` but `auth` does **not**
  match `author`, `pass` does not match `passenger`, and the negative `open` does
  not penalize `openai_api_key`. This removes a class of substring false positives
  (and false penalties) that plain containment produced.
- **Hash-scheme labels are NOT positive**: words like `hash`, `checksum`, `digest`,
  and `integrity` label the protected (non-reversible) form, not a credential, so
  they do not lift a nearby high-entropy hex string above the generic-entropy cap.
  This keeps SBOM content hashes (CycloneDX), SRI digests, and git SHAs out of the
  HIGH band. A password hash is still flagged because its line carries a real
  credential word (`password`/`pwd`).

### Published Ceilings (context cannot lift these)

A ceiling is an upper bound the validator publishes in
`Match.Metadata["confidence_ceiling"]`. Unlike the penalties above it is not an
addend competing with context — nothing downstream can out-vote it. Five apply here:

| Value class | Ceiling | Reason |
|---|---|---|
| A bare 32/40/64-char hex identifier on a line naming nothing secret | 55 | GUIDs, digests, ETags and commit ids share the shape of a key. `api_key = "14f6…"` keeps its full score; `ImageUniqueID: "14f6…"` is capped. A password or token in URI user info is not asked: its position in the URI is its label (#808). |
| An AWS credential whose own bytes contain `EXAMPLE` — `AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | 15 | AWS publishes these in its documentation. Measured before: 84% and 75% MEDIUM, i.e. presented as real credentials (#364). |
| A temporary access key ID (`ASIA…`) with no secret access key or session token value on its line or an adjacent one | 55 | It authenticates nothing alone, and audit exports carry one on every row (#881). The `EXAMPLE` ceiling still wins for `ASIAIOSFODNN7EXAMPLE`. |
| A generic value holding a `-` that no positive keyword or joined stem on its line corroborates | 55 | The value class #881 newly admits: base64url test vectors, RFC 3492 punycode samples, alphabet constants. The validator already caps these at 55; publishing it stops a CSV/TSV document's context boost lifting them to MEDIUM. A hyphen-free value is unchanged. |
| One of the four published example secrets in `publishedExampleSecrets` (`published_example_secrets.go`, which names each value and the page that prints it): the AWS STS reference's example secret access key, Stripe's documented `sk_test_` and `pk_test_` keys, and the example TOTP secret on Google Authenticator's Key Uri Format page | 15 | The publisher's own page prints the value, so it is documentation, not a credential. The match is EXACT on the whole value. Before the list, each of the four read 100 through the generic path (the AWS-specific path already held the AWS key at 15). A real credential with the example text beside it, or a listed value with one character changed, is a different value and keeps its full score (#930). |

All five are **demotions, not suppressions**: the finding is still reported, so it is
still redacted. `--confidence low` shows it; `--explain` reports
`not_test_data: false` and a `likely_test` verdict.

The `EXAMPLE` rule applies only to the `AWS_ACCESS_KEY` and
`AWS_SECRET_ACCESS_KEY` types, both of which are matched as a fixed window an author
cannot widen: a real 20-char `AKIA` key with `EXAMPLE` appended is matched as its first
20 bytes and the appended bytes are never in the match, so the marker can only ever sit
*inside* a window (the AWS secret key's 40-char capture ends the same way). An earlier
version of this paragraph said the longer key "fails detection entirely"; it does not,
it reports the 20-byte window at full confidence, uncapped, and that is pinned by
`TestAKIAWindowPins`. It is deliberately **not** applied to
`API_KEY_OR_SECRET`, which has no length gate and where the same rule would let
anyone silence a real credential by appending seven characters, nor to any provider
row whose body runs to the end of its character run (Stripe, GitLab, Slack), for the
same reason. Vendor **test-mode**
credentials such as `sk_test_…` are unaffected: those authenticate, so they are
real secrets and keep their full confidence, EXCEPT the exact values Stripe prints in its
own documentation (the published-example row above), which sit at 15 like the AWS ones.

Full policy: [docs/proposals/CONFIDENCE_CONTRACT.md](../../../docs/proposals/CONFIDENCE_CONTRACT.md) §7c.

## Implementation Details

### Pattern Compilation

- Pre-compiled regex patterns for performance
- Optimized for common secret formats
- Flexible keyword matching with optional separators

### Entropy Calculation

```go
entropy := 0.0
for _, char := range charset {
    count := strings.Count(data, string(char))
    if count > 0 {
        p := float64(count) / float64(len(data))
        entropy += -p * math.Log2(p)
    }
}
```

## Usage Examples

### Command Line

```bash
# Scan for secrets in a file
./ferret-scan --file config.json --checks SECRETS

# High confidence secrets only
./ferret-scan --file .env --checks SECRETS --confidence high

# Verbose output with entropy scores
./ferret-scan --file app.py --checks SECRETS --verbose
```

### Configuration File

```yaml
profiles:
  security-audit:
    checks: SECRETS
    confidence_levels: high,medium
    verbose: true
    description: "Security audit focusing on secrets detection"
```

## Detection Examples

### ✅ Detected Secrets

```bash
# Cloud Service Keys
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
GOOGLE_API_KEY=AIzaSyDaGmWKa4JsXZ-HjGw7ISLan_Qkby0Oc-0
STRIPE_SECRET_KEY=sk_live_1234567890abcdef1234567890abcdef

# Platform Tokens
GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef123456
GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxxxxxx
SLACK_BOT_TOKEN=xoxb-123456789012-123456789012-abcdefghijklmnopqrstuvwx
DOCKER_TOKEN=dckr_pat_1234567890abcdef1234567890abcdef123456

# JWT Tokens
jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

# SSH Private Keys
-----BEGIN [EXAMPLE] PRIVATE KEY-----
MIIEpAIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8xtarhDdXMCbVvdaZ
[... truncated for security ...]
-----END [EXAMPLE] PRIVATE KEY-----

# Generic API Keys
api_key = "sk_live_51H7qYKJ2eZvKYlo2C8nKqp6rQqXYZ1234567890abcdef"
db_password = "P@ssw0rd!2023_SecureDB"
```

### ❌ Ignored Patterns

```javascript
// Test data
api_key = "test_key_123"

// Placeholder values
password = "your_password_here"

// Short strings
token = "abc123"

// Common words
secret = "password"
```

## Performance Considerations

- **Regex Optimization**: Pre-compiled patterns for better performance
- **Entropy Caching**: Calculated once per unique string
- **Context Limiting**: Bounded context analysis to prevent slowdowns
- **Memory Efficient**: Streaming file processing for large files
- **Line Pre-check**: The keyword pass (the keyword assignment patterns, provider
  literals, JWT and PEM patterns, plural keys, collections and list tails) runs only
  on lines `containsSecretIndicators` admits. Its contract is soundness: a line it
  rejects holds no keyword-pass candidate, so skipping it saves the regex work and
  changes no result. Every keyword stem the patterns are compiled from is admitted at
  any length beside an `=` or `:`, through the same derived matcher the veto uses, so
  `session=<8 bytes>` is scanned like `token=<8 bytes>` (#815). It rejects
  a line under 12 bytes, a lone structural token, a line that none of its admits
  takes, and one shape on purpose: a line that is wholly one benign package-manifest
  member (`"version": "1.3.0",`, `"dev": true,`, `"integrity": "sha512-…",`, a
  `"resolved"` or `"url"` with no user info, query or `=`) with no keyword stem
  anywhere on it. That shape is about half of an npm lockfile, and scanning it costs
  2.2-2.7x of SECRETS CPU there. A JWT marker, a provider prefix or a PEM marker
  admits the line before that rejection is considered. Until #765 three looser
  checks ran first and switched the keyword pass off for a whole line on any
  `"url"`, `"checksum"` or version/boolean member, so a token beside one went
  unreported and unredacted. The entropy pass, the AWS secret-key path, YAML
  sequence items, credentials in URIs and the multi-line pass are not behind the
  pre-check and run on every line.

## Integration

The Secrets Validator integrates seamlessly with:

- **CLI Tool**: Available via `--checks SECRETS`
- **Web UI**: Accessible through the web interface
- **Configuration**: Supports profile-based configuration
- **Suppressions**: Compatible with the suppression system

## HTTP-auth credentials, key containers and password hashes (#902 Part C)

Three kinds of credential carry no `password=` stem next to the value, so the keyword paths never saw
them. Each has its own source in this package. Each is additive: it is dropped when a finding another
path reported already covers its span, so the existing finding keeps its type, text and line. Each
scores its candidates as structural, where the grammar is the corroboration: threshold 50, exempt from
the 55 cap on an unlabelled value, and a test or dev marker lowers the score without dropping the
finding.

**HTTP-auth credentials** (`http_auth.go`, `detection_method` `http_basic_auth`, `npmrc_auth`,
`http_bearer_auth`, `http_auth_scheme`, `netrc_password`, `curl_userinfo`). The reported text is the
credential as written, never the decoded `user:pass`.

| carrier | what is reported |
|---|---|
| `Basic <base64>` and the `.npmrc` `_auth=` line | the base64 blob, when it decodes to printable ASCII `user:pass` whose password (or user, when the password is empty) is a plausible secret |
| `Bearer <token>`, and `Token <token>` on a `Authorization` or `Proxy-Authorization` line | a token of at least 16 characters and at least 3.5 bits of Shannon entropy per byte |
| `.netrc` `password <value>` | the value, on a line with `machine`, `login`, `default`, `account` or `macdef`, or in a file named `.netrc`, `_netrc` or `netrc` |
| `curl -u`, `--user`, `-U`, `--proxy-user` | the password half of `user:password` |

Kept quiet: `WWW-Authenticate: Basic realm=…` and `AuthType Basic` (no blob); `${VAR}`, `$VAR`,
`{{VAR}}` and `<placeholder>` in place of the value (the token charset excludes them); a Basic blob that
decodes to a placeholder, to a pair with no colon, or to a pair with a negative keyword in it, which is
why the worked example in RFC 7617 is not reported; a Bearer value shorter than 16 characters or with the
entropy of a word ("bearer bonds"); and a `password <word>` in prose with no `.netrc` keyword on the line.

**Private-key containers outside 5-dash PEM** (`private_key_containers.go`, `detection_method`
`putty_private_key`, `armoured_private_key`, `openvpn_static_key`, `age_secret_key`). The whole container
is the finding, scored like the PEM arm (95), typed `SSH_PRIVATE_KEY` except for the OpenVPN and age
keys, which are `API_KEY_OR_SECRET`.

| container | what is reported |
|---|---|
| PuTTY `.ppk` (any `PuTTY-User-Key-File-<N>` version) | the header through the `Private-Lines` record's base64 lines and the `Private-MAC` trailer, with real line breaks, CRLF, indentation, or a literal `\n` escape between lines (a `.ppk` inside a JSON string) |
| 4-dash armour (ssh.com `SSH2 ENCRYPTED PRIVATE KEY`), or 5-dash armour whose `… PRIVATE KEY` label the PEM pass does not know | BEGIN line through the END line that carries the same label |
| OpenVPN static key and `tls-crypt-v2` client or server key | the armoured block |
| age identity | `AGE-SECRET-KEY-1` and its 58 bech32 characters, bounded by non-alphanumerics; the checksum is not verified |

Kept quiet: a PEM `PUBLIC KEY` block, an `ssh-ed25519 …` public line, an `age1…` recipient; a PuTTY header
quoted in prose, or a header and public lines with no `Private-Lines` record after it; `openvpn
--genkey` in a README; a BEGIN line with no matching END; an age identity one character short or glued to
a word. A PEM the existing pass reports is not reported twice, and a `.ppk` held whole in a JSON string
under `"private_key"` keeps that finding.

**Password hashes** (`password_hashes.go`, `detection_method` `password_hash`, `password_hash_record`):
the grammar table is in "Password hashes and JWK private members" above. Kept quiet: the shell shapes that share a hash's `$` framing
(`"$1$2"`, `$USER$HOST$SUFFIX`, a Makefile `$$a$$a`), `$6$` named in a sentence, shadow and passwd
records whose password field is `x`, `*`, `!` or `!!`, a hash one character short of its scheme's tail
length or with the tail running on, a hash behind a Make `$$` escape, and a value that is a variable
reference or `<redacted>`.

These sources run once per line (or once per file, for the containers) and are anchored by
`TestValidatorComplexityIsSubQuadratic` in `internal/goldencorpus/` (#1023), one row each for Basic and
Bearer headers, PuTTY `Private-Lines`, a long `$6$` line, and a JWK with many members.

## Quoted values that hold a quote (#1112)

The two quoted keyword patterns (`keyword = "value"`, `"keyword": "value"`) read the value with
`quotedSecretValue` (`quoted_value.go`). A double-quoted value ends at the first unescaped `"`, so
`\"`, every other backslash pair and a `'` are part of it; a single-quoted value ends at the next
`'`, so a `"` is part of it. Text is the raw bytes between the quotes, escapes not decoded, so
redaction covers the whole literal. What neither reading closes (mixed quotes, a value shorter than
8 once each escape counts as one, a value that ends in an odd run of backslashes with no unescaped
`"` after it) is matched as before, up to the first quote of either kind.

Before #1112 every quoted value stopped at that first quote: a JSON password holding `\"` was
reported up to the backslash and redaction left the rest in cleartext, and one with fewer than 8
bytes before the inner quote was not reported. A value that holds a quote now reports whole, with a
new Text and suppression hash. Every other finding keeps its Text and hash.

The new reading is additive. Where the inner quote really closed the value (a backslash is a
literal in PowerShell, batch, INI, in a single-quoted YAML or shell string and in a Windows path; a
mixed quote closes a value for the old reading), the long value runs on to the next quote of its
kind. It can run into a later assignment to the same key on the line, or over a URI user info, a
curl `-u` credential or an `Authorization` header that the structural sources report, and it often
scores lower than the value up to its inner quote. The rule:

> Every finding the old reading reports on a line is either reported with the same Text and
> Confidence, or contained in a reported finding whose Confidence is at least as high.

So on a line where a value read past an inner quote, the same pattern with the old value grammar
runs as well (`appendLegacyQuoted`), and each value it finds is reported, with its old Text,
Confidence and suppression hash, unless a reported finding contains it and dominates it: at least
its confidence, and a published ceiling no lower than its own, so the order survives the document
adjustment the scan adds after the validator returns. The later assignment is reported next to the
long value; the old reading of the first value, up to its inner quote, is not a second finding when
the long value reports those bytes at least as high, and is reported when the long value scores
lower or under the threshold. A structural finding inside a long value is kept on the same terms
(`spanInsideAnyReported`, `spansInsideReported`); inside any other reported finding it is dropped
as before. A line where no quoted value holds a quote runs no extra pattern and none of this.

### An unquoted value that holds `#`, `;` or `,`

The unquoted patterns take a value of bytes that are not white space, a quote, `#`, `;` or `,`,
so their value ends at the first of those three. In a file whose unquoted right-hand side is a
literal that cut a password in two (#1268): with the byte in its first eight bytes nothing was
reported, and with it later the value was reported and redacted only up to it, so the redacted
copy kept the rest. Docker Compose's `.env` syntax and YAML 1.2.2 (section 6.6) both say a comment
needs white space before its `#`; a Java `.properties` value, a shell word and a Dockerfile `ENV`
value treat a glued `#`, and `.env`, properties, INI and YAML a glued `;` or `,`, as part of the
value.

`literal_value.go` reads the file's name (`unquotedValueGrammarFor`) and, in such a file, lets the
value run on through a `#`, `;` or `,` glued to more value bytes, or through a run of them (`#;`,
`,,`), at any position from the second byte on (`literalValueEnd`):

| file | a glued `#` | a glued `;` | a glued `,` |
|---|---|---|---|
| `.env`, `.env.*`, `*.env`, `.envrc`, `.properties`, `.ini`, `.cfg`, `.conf`, `.cnf`, `.yaml`, `.yml` | part of the value | part of the value | part of the value |
| `.sh`, `.bash`, `.zsh`, `.ksh`, `Dockerfile`, `Containerfile` | part of the value | ends it (it ends the command) | part of the value |
| everything else: program text, JSON, markup, prose, input with no name | ends it | ends it | ends it |

A glued `;` or `,` still ends the value when what follows opens the next pair (`key=`, `key:`,
`--flag=`, or a connection-string key with a space such as `Initial Catalog=`), when it cannot start
a value (`$NAME`, `${NAME}`, `<placeholder>`, a bracket), and when it separates a list of
credentials where the list-tail walk reports the next one: right after the head the unquoted
patterns matched, the head could be reported on its own and so could a later element, so
`KEY=<v1>,<v2>` and `KEY=<v1>,,<v2>` still report two values. Anywhere else (`KEY=<v1>#x,<v2>`) the
value runs on, rather than leave a member nothing reports in the copy. A value is never lengthened
past 512 bytes. A URL's query or fragment parameter is read as before, since a `#` there opens the
fragment. The patterns themselves are unchanged, so every other file reports exactly what it did.

A value the unquoted patterns cannot match, because a `#`, `;` or `,` comes within its first eight
bytes, is found by a second set of patterns, two windows of exactly eight bytes per keyword: one
whose eighth byte is a value byte and one whose eighth byte is one of the three (round 3: a value
glued exactly at its eighth byte, `DB_PASSWORD=Hn4vQ8z#Lp2Xk7mRt`, was matched by neither). Each
window is its own pattern with its own scan, so a match takes no more than eight bytes of value and
an assignment glued after a short value (`A_PASSWORD=Hn4vQ8z;B_PASSWORD=<v>`) is still found.

**The verdict is the head's.** The part of the value the patterns matched, the head, is judged
exactly as before: its type, its filters, its ceilings, its confidence and its arbitration against
the line's other paths are all decided on the head's own bytes and span. Only then does a generic
finding whose value runs on report the whole value: its text, columns and redacted span grow, and
its confidence is the head's, or the whole value's when that is higher, within both values'
ceilings, unless the head was scored down for what it is (a dominating common or test word, a
listed placeholder, a variable name, a published example). So a finding reported before keeps its
type and is never lowered by a repetitive or long tail; a head the cut drops (`your-password-here`)
stays dropped; a token another path types (GitHub, Stripe, Slack, a JWT, the AWS secret-key path)
keeps its own span, and the glued tail stays in the copy as before, because such a token has a fixed
grammar; and a value is not grown over another finding on its line.

A value the cut has no verdict on, glued in its first eight bytes or whose part before the first
glued byte is a word or digits, is scored apart from the line's other candidates and added only where
it overlaps no finding. It is no candidate when every piece is plain: a single-case or sentence-case
word, such a word with a number when the piece is shorter than 8 bytes (`sha256`, `scope1`,
`Digest2`), a version or a number: `admin,user,guest`, `value#comment`, `Bearer,Basic,Digest2`. The
stated cost: a password made only of such pieces (`Pass1#Word2`) is not reported, as before.

A `$` as the first byte is left as it was: in a shell script, a Dockerfile and a `.env` file read by
Compose `$NAME` is a reference to another variable, whatever the name looks like.

## The word of a `${NAME:-word}` expansion (#1282)

A key that is the parameter of an expansion (`${` or a Makefile's `$${` directly before the name, the `:`
directly after it) is no assignment: the value is the expansion's word, up to its closing brace, and the
word is judged by the rules of a plain assignment (#1282, `expansion_word.go`), so it reports what the
same value after `KEY=` reports. A word is dropped only when it is a reference and nothing else: a
variable (`$POSTGRES_PASSWORD` or `${CI_JOB_TOKEN}` as the word), a command substitution or a backtick
command (the end of `$(read_token NAME)` is found over its blanks, quotes and nested levels, within 512
bytes), a message after `:?`, and `$$`, the process id. A placeholder and a rooted path report nothing, as
after `KEY=`, and a literal word is reported as the word alone, so the redacted copy keeps the operator
and every brace. A nested default is judged by its innermost word, to 8 levels (`expansionDepthMax`). In a
file whose name says it is a configuration file (an environment file, YAML, properties, INI) `$$` is
Compose's literal `$`, part of the word; in a shell script, a Dockerfile and a file whose name does not
say (a script called `entrypoint`), it is the process id.

What the step cannot account for whole keeps the reading it had before, with the operator and the brace in
the text: a word that starts with a reference and goes on (`${ENV_NAME}<v>`, `$(hostname)<v>`,
`${B:-<v>}_dev`, a process id's `$$-$RANDOM`), a command that does not end in the word, a nesting deeper
than 8, an expansion that does not close on its line, another expansion glued after the closing brace, and
a value glued after the brace of a word that would be dropped. Two stated costs: the word of `:?` is never
reported (`${DB_PASSWORD:?<v>}`), and a tail glued after the brace of a reported word
(`${DB_PASSWORD:-<8 bytes>}<tail>`) stays in the redacted copy.

## A list under a plural key (#1281)

A plural key (`API_KEYS=`, `tokens:`, `client_secrets:`: a stem followed by an `s`, read by patterns of its
own since #749) reported the first member of a list only: `API_KEYS=<k1>,<k2>` reported `<k1>`, and the
redacted copy kept `<k2>`, while `API_KEY=<k1>,<k2>` reported both. A plural head now starts the list-tail
walk a singular head starts (`findListTailSecrets`), with the same filter on the head and the same element
grammar, so the walk ends where it ends after a singular key: at the next pair, a `$NAME` reference, a
bracket, prose after a space. The plural heads are the matches the plural patterns already found on the
line, so no pattern runs twice. A plural key that is the parameter of an expansion is no key either, and
its word is judged as a singular key's word is (#1282): `${API_KEYS:-<k1>,<k2>}` reports `<k1>` and
`<k2>`, and the copy keeps the operator and the brace. Two things stay as they were: a plural key's value
does not run on through a glued `#`, `;` or `,` in a configuration file or a script, as a singular key's
value does (#1268), so `API_KEYS=<k1>#x,<k2>` reports `<k1>` and the copy keeps `#x,<k2>`; and a key whose
stem the patterns do not know (`KEYS=`, `SECRET_KEY_FALLBACKS=`) is not read.

## Values that point at a credential, hide one or name one (#1303)

`notACredential` (`not_a_literal.go`) is the second value-intrinsic filter, applied once per candidate
right after `nonLiteralValue`. It reads the candidate's own bytes and, for a name, the key directly
before the value. One named rule per shape:

| Rule | Not reported | Still reported |
|---|---|---|
| `template-action` | a candidate inside `{{ ... }}`, `{% ... %}` or `<% ... %>` on the same line (`password: {{ .Values.smtp.password \| b64enc }}`) | a one-word string literal that is the value (`{{ "word" \| b64enc }}`, `default "word"`, `print "word"`); a generated-looking word anywhere in an action (`(dict "password" "Zx8nB3vM1qW5eR7t")`); a literal beside or after an action |
| `ciphertext` | `ENC(...)`, `ENC[AES256_GCM,...`, `vault:v<N>:...`, `{cipher}...`, an `AQICAH...` or `AQECAH...` blob | `ENC(` with no closing `)`, a short body |
| `secret-store-pointer` | `ref+<store>://...`, `op://<vault>/<item>/...`, `vault:<path>/...#<key>`; an ARN, and the part of one that the word `secret` in it leaves as the value (`prod/db-AbCdEf` of `arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf`) | a value that only starts like one; a value after `secret:` that is in no ARN |
| `single-reference` | `$NAME`, `${NAME}`, `%NAME%`, and a whole `$(...)`, Compose `$$(...)` or backtick command that carries no literal (`$(mktemp)`, `$(vault read -field=password secret/db)`, `$(echo "$OTHER")`); a tool's own lookup of the environment: Symfony's `%env(APP_SECRET)%`, with its processors, and LiteLLM's `os.environ/OPENAI_API_KEY` | a reference with a literal beside it, `${NAME:-word}` (#1282); a command that carries the value: a generated-looking word anywhere in it (`$(echo Zx8nB3vM1qW5eR7t)`, `$(printf '%s' 'Lm4kJ9hG2fD6sA8p')`), or a literal argument of `echo` or `printf` (`$(echo "admin:hunter2" \| base64)`); a lookup of a generated-looking word (`os.environ/Zx8nB3vM1qW5eR7t`) |
| `literal-before-reference` | a reference after a literal of fewer than eight bytes, the shortest value this check reports: `AWS4$AWS_SECRET_ACCESS_KEY` and `AWS4${AWS_SECRET_ACCESS_KEY}` (the name in upper case and of two or more words), `Bearer $(kubectl get secret ...)` and `:$(encode "$OTHER")` (a command word and a blank, whole or cut at a quote, that carries no literal) | a literal of eight bytes or more before the reference (`hunter22$SUFFIX_NAME`); a name of one word or in lower case (`Pass$WORD`, `Admin$ecret_value`); anything after the reference; a command that carries the value (`x$(echo Zx8nB3vM1qW5eR7t)`) |
| `cut-command-substitution` | `$(tr -d ` (a substitution cut at its first quote) whose command, read on from the line, carries no literal | the same head when the command carries one |
| `upper-identifier` | two or more upper-case words of letters (`YOUR_APP_SECRET`) | words with digits |
| `name-under-reference-key` | a lower-case kebab or snake name with a secret word under a key that holds the name of a Kubernetes Secret (`existing...Secret` such as `existingSecret` and `existingPasswordSecret`, `...tlsSecret`, a key that says what the Secret holds, `...ScriptsSecret`, `...CertificatesSecret` and `...VarsSecret` such as `initScriptsSecret` and `extraEnvVarsSecret`, and `<secret word>SecretKey` such as `keystorePasswordSecretKey`); a name that ends in `creds` or `credentials` under `<secret word>Credentials` (`KAFKA_SSL_KEYSTORE_CREDENTIALS: kafka_keystore_creds`) | a weak or sample secret under a key that holds the secret (the keys `secret`, `client_secret`, `clientSecret`, `JWT_SECRET`, `SECRET_KEY`, `JWT_SECRET_KEY`, `credentials` and `ADMIN_CREDENTIALS`); a name under `passwordsSecret` or `jksSecret`; a name with no secret word; a random value under any key |
| `name-list-item` | the same name as a bare list item under `secrets:` (`- db-password`) | an item under `passwords:`, `tokens:`, `credentials:` or `client_secrets:` |
| `rooted-path` | `/etc/kafka/secrets`: two or more lower-case segments | a path with a generated-looking segment |
| `oauth-urn` | a `urn:` value of the OAuth grant types, and the part of one the `oauth` stem leaves | |
| `url-host` | the host of a URL whose user is a reference with a secret word and whose password is empty: `@api.example.com/v1` of `https://$API_KEY:@api.example.com/v1` | a value that starts with `@` under a key or in a `user:password` pair with no `://` before it; one with a second `@` |
| `angle-placeholder` | `<my-registration-token>`, `<YOUR_RECAPTCHA_PRIVATE_KEY>`; one secret word in one case (`<PASSWORD>`, `<token>`) | `<Sup3r-S3cret-w0rd>`; one word that is no secret word (`<secretvalue>`, `<CHANGEME>`) |
| `key-fingerprint` | 40 upper-case hex digits under `key` or a key named `...fingerprint` | the same under `api_key` |
| `cut-call` | `substr($0`, `RLENGTH)`, a dotted call with more `(` than `)` whose arguments are identifier words (`StreamUtils.copyToString(resource.getInputStream()`), and a call cut at the quote of its first argument, whose callee is two or more words in snake or camel case (`get_secret_value(` of `get_secret_value("hub.db.password")`); not in a file the #753 gate parses, except for a value the gate kept as text | a callee with no dot and more after its parenthesis (`Pa55(word`), a callee of one word, the same bytes inside quotes, a dotted call that closes, a call that holds a quote, a backtick or a generated-looking argument |
| `shell-pipeline`, `query-fragment` | a value with ` \| word` that carries no literal (`cat /run/secrets/x \| base64 -d`), `&name=value`; not in a file the #753 gate parses | a pipeline that carries the value (`$(echo Zx8nB3vM1qW5eR7t \| base64)`) |

Only `ciphertext`, `secret-store-pointer` and `key-fingerprint`, whose shapes are generated-looking by
nature, apply to a candidate that holds a generated-looking word. Every other rule reads a candidate as a
reference, a name or code, and leaves such a candidate as it was: a generated literal inside a template
action, a query fragment whose value is one, a path with a generated segment. A value that runs on
through a glued `#`, `;` or `,` (#1268) is judged whole, so an upper-case identifier with a `#` and a
password after it is reported.

A key is read by its words (`keystorePasswordSecretKey` is keystore, password, secret, key), so
`MONKEY_SECRET_KEY` is not a key that ends in the word `key` before `secret key`. A word looks
generated when it has eight or more characters and its characters change class (lower-case letter,
upper-case letter, digit) at five places or more and at two of every five neighbouring pairs or more:
`Zx8nB3vM1qW5eR7t` and `kTmQzLwXvB2nRpYa` do, `Le_PKCS8Password`, `copyToStringFromInputStream`,
`secp384r1`, `base64` and `ami-0abcdef1234567890` do not.

Each rule gives up a class of real credential: a password that starts with `ENC(` and ends with `)`, an
upper-case two-word password of letters, a lower-case passphrase of words that holds a secret word under
`existingSecret`, `tlsSecret` or a `...PasswordSecretKey`, a password of fewer than eight bytes before a
`$` and an upper-case name of two or more words, and the other rows above. The reference rules do not
cover a candidate that runs past what they match: a `{{ .Release.Name }}-suffix` value is read as before.
