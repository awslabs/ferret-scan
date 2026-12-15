### 🐛 Bug Fixes

- **secrets (a password after `export`, `ENV` or `ARG`, in a list item or under a dotted key):** a
  password written `export DB_PASSWORD=<pw>`, `declare -x`, `typeset`, `readonly`, `local`, `set`
  (also `set "K=v"` in a batch file), `ENV` or `ARG`, as a YAML list item that holds a key
  (`- DB_PASSWORD=<pw>`), or under a key with a `.` or a `-` (`spring.datasource.password=<pw>`,
  `db-password: <pw>`) is now 100 HIGH, as the same value after `DB_PASSWORD=` in a short `.env` is.
  Before, it was 85 MEDIUM wherever the file's other lines were commands: the 15 points of a
  `Configuration` document are decided once per file from the share of its lines that start with
  `identifier=` or `identifier:`, and none of those forms does, so ferret-scan run with the published
  hook's arguments exited 0 on a `deploy.sh`, a Dockerfile, a batch file or a Spring file that held a
  password. The candidate's own line now adds the same 15 points when it is one of those forms, holds a
  secret keyword of its own, the document type added nothing, and the file has no programming-language
  extension (`.go`, `.py`, `.js`, `.java` and the others score as before). The prefix words are
  matched in lower case or upper case, with flags and several assignments (`ENV A=1 DB_PASSWORD=<pw>`);
  a plain `DB_PASSWORD=<pw>` among commands, a flag (`mysql --password=<pw>`), an assignment after a
  command, a commented line and a sentence are unchanged. The redacted copies, the suppression
  rules' hashes and every other check are unchanged. On 6,510 configuration files, scripts and
  Dockerfiles from 25 public repositories, 3 findings go from MEDIUM to HIGH (two Python lines of a
  Helm template and the literal default of a Spring `${NAME:default}` placeholder, none a live
  credential) and 2 findings that scored just under the reporting floor appear at MEDIUM.
  Part of [#1280](https://github.com/awslabs/ferret-scan/issues/1280); a plain `KEY=<value>` line in a
  script of commands (`DB_PASSWORD=<pw>` among `cd` and `./run`) stays 85 MEDIUM and is left to a
  second change.
  ⚠ A hook that runs the SECRETS check, and ferret-scan run with the published hook's arguments, now
  exit 1 on a line of these forms that they let through before. A suppression rule keeps matching: its
  hash does not include the confidence.
