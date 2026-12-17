### 🐛 Bug Fixes

- **secrets (a password on a plain `KEY=value` line among commands or prose):** a password written
  `DB_PASSWORD=<pw>` among the commands of a script, or in a runbook whose other lines are sentences,
  is now 100 HIGH, as the same line is in a `.env`
  ([#1280](https://github.com/awslabs/ferret-scan/issues/1280), its third step). Before, it was 85
  MEDIUM: the 15 points of a `Configuration` document are decided once per file from the share of
  its lines that start with `identifier=` or `identifier:`, so a script of six lines with one such
  line never earned them, and ferret-scan run with the published hook's arguments exited 0 on a
  `deploy.sh` that held a password. The candidate's own line now adds the points when the document
  type added nothing, the line holds a secret keyword of its own and the file has no
  programming-language extension, as it does for `export`, `ENV` and the other forms since v2.9.1.
  On a line that starts with `identifier=` every candidate gets them, so
  `APP_ENV=prod DB_PASSWORD=<pw> ./run.sh` is HIGH too; on a line that starts with `identifier:`
  only the value of that key does (`Password: <pw>`), because a `:` after the first word is also a
  label in prose, the scheme of a URL and the level of a log line (`Example: password=<pw>` stays 85
  MEDIUM). An assignment after a command (`cd /srv/app; DB_PASSWORD=<pw>`), a flag
  (`mysql --password=<pw>`), a comment, a Dockerfile `RUN K=<pw> ./configure`, a PowerShell
  `$env:K = '<pw>'` and source files are unchanged. A reference, a path, a number or a name under a
  secret word still reports nothing. No finding of another check changes, none is lowered or
  removed, and the suppression rules' hashes are as they were.
  ⚠ ferret-scan run with the published hook's arguments, and a hook that runs the SECRETS check, now
  exit 1 on a commit that such a line let through. On 8,476 files of 25 public repositories (7,188
  configuration files, scripts and Dockerfiles, and 1,288 of their documentation and build files)
  20 findings go from MEDIUM to HIGH and 10 files are blocked that were not, none of them for a live
  credential: 11 sample or default passwords in documentation and the hash of one, 3 placeholders
  (`CHANGEME`, `your-secret-key`), and 5 values that are no credential (a reference glued to four
  literal characters, the host of a URL after a `$NAME:` reference, a call cut at its parenthesis,
  the name of a secret and a reference in another tool's syntax). 13 findings that scored just under
  the reporting floor appear at MEDIUM, and a redacted copy now masks them. A sample password in a
  README now blocks a commit as the same line in a `.env.example` does: suppress it, or write a
  placeholder such as `<your-password>`, which is not reported.
