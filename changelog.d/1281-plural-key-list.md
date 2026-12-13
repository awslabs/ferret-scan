### 🐛 Bug Fixes

- **secrets (lists under a plural key):** every credential of a list under a plural key is now
  reported, as under the singular key. `API_KEYS=<k1>,<k2>`, `TOKENS=<k1>,<k2>,<k3>`,
  `PASSWORDS=<k1>;<k2>`, `JWT_SECRETS=<k1>,<k2>`, `api_keys: <k1>, <k2>` in YAML and INI, and the same
  lines in a `.txt`, a `.properties` file, a script or a Dockerfile reported `<k1>` alone. A JSON report
  counted one finding, and every redacted copy (`simple`, `format_preserving`, `synthetic`) kept the
  later keys in clear text while `--fail-on-incomplete` exited 0. Each member is now reported in the band
  of the first and masked in every copy. A list in the word of an expansion is read as for a singular
  key (#1282): `API_KEYS=${API_KEYS:-<k1>,<k2>}` reports `<k1>` and `<k2>` instead of `-<k1>`, and the
  copy keeps the operator and the brace. Lists under a singular key, bracketed collections and YAML
  block sequences report what they did. On 6,510 configuration files, scripts and Dockerfiles from 25
  public repositories and on the public corpus no finding changes
  ([#1281](https://github.com/awslabs/ferret-scan/issues/1281)).
  ⚠ A file with such a list now reports one finding per member, so a pipeline that counts findings
  sees more, and a hook that runs the SECRETS check can block on a later member where the first member
  is below the band it blocks on. A finding inside an expansion under a plural key gets a new text
  (`-<k1>` becomes `<k1>`), and with it a new suppression hash, so a rule written for it has to be
  regenerated.
