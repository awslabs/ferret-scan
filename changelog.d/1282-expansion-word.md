### 🐛 Bug Fixes

- **secrets (`${NAME:-word}` expansions):** the name and `:` of an expansion are no longer read as a
  key and a delimiter, with the operator and the closing brace taken as part of the value. The word
  after the operator is judged as the value of a plain assignment instead, and reports what the same
  value after `KEY=` reports. A word that is a reference and nothing else
  (`${DB_PASSWORD:-$POSTGRES_PASSWORD}`, `${TOKEN:-$(read_token NAME)}`, `${A_PASSWORD:-${B_TOKEN}}`),
  a `:?` message (`${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set}`), a placeholder and a rooted path
  now report nothing, as `DB_PASSWORD=$POSTGRES_PASSWORD` does. Before, each was `API_KEY_OR_SECRET`,
  most at 100 HIGH, and the hook's arguments exited 1 on an `entrypoint.sh` or a `docker-compose.yml`
  that holds no credential. A literal word is reported as the word alone (`${DB_PASSWORD:-<pw>}`, the
  nested `${DB_PASSWORD:-${POSTGRES_PASSWORD:-<pw>}}`, Compose's `${DB_PASSWORD:-$$<pw>}`, Spring's
  `${DB_PASSWORD:<pw>}`), in the band it had. The mask then covers the word alone, and the redacted
  copy keeps the operator and every closing brace (`${DB_PASSWORD:-[API_KEY_OR_SECRET-REDACTED]}`),
  so the copy of a script still parses. A word that starts with a reference and goes on
  (`${ENV_NAME}<pw>`, `$(hostname)<pw>`, `${B:-<pw>}_dev`) keeps the reading it had. `$$` is Compose's
  literal dollar sign only in a configuration file (`.env`, YAML, properties, INI); in a shell script,
  a Dockerfile and a file whose name does not say, it is the process id
  (`${SESSION_TOKEN:-$$-$RANDOM-session}` stays 75 MEDIUM). On 6,510
  configuration files, scripts and Dockerfiles from 25 public repositories, 319 findings go (174
  HIGH, 145 MEDIUM, in 210 files), none of them a credential, and 70 files are no longer blocked by
  the hook's profile. One literal word goes (`-invalid}`: the word `invalid` is too short), and one
  Spring default that the brace had hidden is new at 85 MEDIUM, as its plain form reports
  ([#1282](https://github.com/awslabs/ferret-scan/issues/1282)).
  ⚠ A suppression rule written for a finding inside an expansion stops matching. A rule for a
  reference or a message is no longer needed. A rule for a literal word has to be regenerated,
  because the finding's text, and with it the rule's hash, is now the word without the operator and
  the brace. A literal word whose first `#`, `;` or `,` follows one to six bytes is now reported where
  `DB_PASSWORD=<v>` with the same value is (#1268: `.env`, `.yaml`, `.properties` and the other
  configuration files, and for `#` and `,` scripts and Dockerfiles), so a commit can be blocked that
  passed before. Two costs: the word of `:?` is a message and is never reported
  (`${DB_PASSWORD:?<pw>}` reports nothing), and a tail glued after the closing brace of a reported
  word (`${DB_PASSWORD:-<8 bytes>}<tail>`) stays in the redacted copy.
