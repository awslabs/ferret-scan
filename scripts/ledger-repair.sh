#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# ledger-repair.sh: after a push to main whose tree self-scan failed, commit the re-anchored
# suppression ledger when, and only when, the failure is a suppressed line that moved (#1235). The
# workflow .github/workflows/ferret-scan.yml (job repair-ledger) only wires this script; the guards
# are here so that scripts/selfscan/ledger_repair_test.go can break each one. The guide is
# docs/testing/SELF_SCAN.md ("Main repairs a moved rule").
#
# Why it exists: a ledger rule is tied to its line, so two pull requests that are each green can turn
# main red when merged together (a document gains lines above a suppressed line). The rule is
# re-anchored by scripts/self-scan.sh --regenerate; this script lets main do that itself, the way
# .github/workflows/changelog-promote.yml does after a release (#954), with the limits below.
#
# Environment (all set by the workflow; a missing or different value stops the script, exit 2):
#   GITHUB_EVENT_NAME=push, GITHUB_REF=refs/heads/main, GITHUB_REPOSITORY=awslabs/ferret-scan,
#   GITHUB_SHA=<the commit the run scanned>, and HEAD of the checkout at that commit with a clean tree.
#   LEDGER_REPAIR_TOKEN   optional. The workflow's own GITHUB_TOKEN, given to `git ls-remote`,
#                         `git fetch` and `git push` only; the scan and the build never see it.
#   LEDGER_REPAIR_REMOTE  optional, default origin (the tests point it at a bare repository).
#   GITHUB_OUTPUT, GITHUB_STEP_SUMMARY   optional; written when set.
#   FERRET_BIN            optional, passed to scripts/self-scan.sh (without it the script builds ./cmd).
#
# What it does, in order. A step that says no ends the run; nothing is committed before step 6.
#   1. The event guard above. Any other event, ref or repository: exit 2, nothing done.
#   2. main is still the commit that was scanned. If the remote main moved, move to it and start
#      again there (at most 3 times): the rest of this list is judged on the commit it will be
#      committed on, never on an older one.
#   3. The tree gate (scripts/self-scan.sh --scope tree --mode block) fails with HIGH findings (exit 1).
#      Exit 0 is the end: a newer commit already has a green gate (exit 0), or the same commit passes
#      now although its scan failed (exit 1: not repaired and not hidden). Exit 2 fails closed (exit 2).
#   4. scripts/self-scan.sh --regenerate reports new=0, renamed=0 and ambiguous=0. A new finding is a
#      decision for a pull request. A renamed rule carries a reason judged in another file; a person
#      decides whether it fits here, as the promotion's own change is the only case that moves it.
#   5. The candidate ledger differs from the committed ledger only in rules the regenerate lists as
#      rewritten: same ids in the same order, same header, and in each changed rule only hash,
#      line_number and last_seen_at differ, with the line number changed. Then the candidate, scanned in
#      block mode through --suppressions, gives HIGH 0, nothing not examined, exit 0.
#   6. One commit, the ledger only, as github-actions[bot], with "[skip ci]". It names the rules it
#      moved and the commit it repaired. It is pushed to main with a plain fast-forward push, so the
#      remote refuses it if main moved since step 2; then step 2 runs again on the new head.
#
# Exit status: 0 repaired, or a newer main is already green; 1 refused (a guard said no, or main moved
# 3 times); 2 the guard of step 1 failed or something could not be established (fail closed).
# Outputs (GITHUB_OUTPUT): repaired=true|false, commit=<sha of the commit pushed>.
# Every command whose status matters is tested; a runner starts a step with `bash -e`, so errexit is
# switched off here and no status is lost to it.
set -uo pipefail
set +e

max_attempts=3
bot_name="github-actions[bot]"
bot_email="41898282+github-actions[bot]@users.noreply.github.com"
remote="${LEDGER_REPAIR_REMOTE:-origin}"

say() { printf 'ledger-repair: %s\n' "$*"; }
note() { # a line for the job summary
    say "$*"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then printf '%s\n\n' "$*" >>"$GITHUB_STEP_SUMMARY"; fi
}
output() {
    if [ -n "${GITHUB_OUTPUT:-}" ]; then printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; fi
}
refuse() { # exit 1: a guard said no; the run is red and nothing was committed
    local m="${*//$'\n'/ }"
    printf '::error title=self-scan ledger::%s\n' "$m"
    note "Ledger not repaired: $m"
    output repaired false
    exit 1
}
die() { # exit 2: fail closed
    local m="${*//$'\n'/ }"
    printf '::error title=self-scan ledger::%s\n' "$m"
    note "Ledger repair stopped: $m"
    output repaired false
    exit 2
}

# git against the remote, with the workflow's token for this one command and no other. A token in the
# environment of the build or the scan could be read by the code being built.
git_remote() {
    if [ -n "${LEDGER_REPAIR_TOKEN:-}" ]; then
        local auth
        auth="$(printf 'x-access-token:%s' "$LEDGER_REPAIR_TOKEN" | base64 | tr -d '\n')"
        GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" \
            GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $auth" git "$@"
    else
        GIT_TERMINAL_PROMPT=0 git "$@"
    fi
}

# without_token runs a command (the scan, the build) with no token in its environment.
without_token() { env -u LEDGER_REPAIR_TOKEN "$@"; }

# 1. The event guard.
[ "${GITHUB_EVENT_NAME:-}" = push ] || die "refusing to run for the event '${GITHUB_EVENT_NAME:-}'; this repairs main after a push"
[ "${GITHUB_REF:-}" = refs/heads/main ] || die "refusing to run for the ref '${GITHUB_REF:-}'; this repairs refs/heads/main"
[ "${GITHUB_REPOSITORY:-}" = awslabs/ferret-scan ] || die "refusing to run for the repository '${GITHUB_REPOSITORY:-}'"
sha0="${GITHUB_SHA:-}"
case "$sha0" in
    *[!0-9a-f]* | '') die "GITHUB_SHA '$sha0' is not a commit id" ;;
esac
[ "${#sha0}" -eq 40 ] || die "GITHUB_SHA '$sha0' is not a full commit id"

repo="$(git rev-parse --show-toplevel 2>/dev/null)" || die "run this inside the checkout"
cd "$repo" || die "cannot enter $repo"
[ "$(git rev-parse HEAD)" = "$sha0" ] || die "HEAD is not $sha0; the checkout must be the commit the run scanned"
[ -z "$(git status --porcelain --untracked-files=all)" ] || die "the checkout is not clean"
for tool in git jq python3 tar base64; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

# The ledger is the profile's suppressions.file, read as scripts/self-scan.sh reads it.
ledger_rel="$(awk '
    /^suppressions:[[:space:]]*$/ { inblock = 1; next }
    inblock && /^[^[:space:]#]/ { inblock = 0 }
    inblock && $1 == "file:" { v = $2; gsub(/^["\047]|["\047]$/, "", v); print v; exit }
' .ferret-scan/selfscan.yaml 2>/dev/null)"
[ -n "$ledger_rel" ] || die "the profile .ferret-scan/selfscan.yaml names no suppressions.file"
case "$ledger_rel" in /* | ../* | */../* | .git/* | .git) die "the ledger path '$ledger_rel' is not inside the repository" ;; esac
[ -f "$ledger_rel" ] || die "the ledger $ledger_rel is missing"

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ledger-repair.XXXXXX")" || die "mktemp failed"
trap 'rm -rf "$work"' EXIT

# count <file> <name>: a count from a name=value file; empty unless it is 1 to 9 digits.
count() {
    local v
    v="$(sed -n "s/^$2=//p" "$1" 2>/dev/null)"
    case "$v" in '' | *[!0-9]* | ??????????*) return 1 ;; esac
    printf '%s' "$v"
}

# The comparison of step 5. Prints the moved rules, one per line; exit 3 with the reason on stderr
# when the candidate changes anything but the anchor of a rule the regenerate listed as rewritten.
compare_ledgers() { # <committed> <candidate> <rewritten ids, space separated>
    python3 - "$1" "$2" "$3" <<'PY'
import re, sys

orig_path, cand_path, listed = sys.argv[1], sys.argv[2], set(sys.argv[3].split())
RULE = re.compile(r"^(\s*)- id:\s*(\S+)\s*$")
ANCHOR = {"hash", "line_number", "last_seen_at"}

def refuse(why):
    print(why, file=sys.stderr)
    sys.exit(3)

def split(path):
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines(keepends=True)
    start = next((i for i, l in enumerate(lines) if re.match(r"^rules:\s*$", l)), None)
    if start is None:
        refuse(f"{path}: no top-level rules: key")
    blocks, indent = [], None
    for line in lines[start + 1:]:
        m = RULE.match(line)
        if m and (indent is None or len(m.group(1)) == indent):
            indent = len(m.group(1))
            blocks.append([m.group(2), [line]])
        elif blocks and (not line.strip() or line.startswith(" " * (indent + 1))):
            blocks[-1][1].append(line)
        else:
            refuse(f"{path}: a line this script does not understand after the rules began: {line!r}")
    return lines[: start + 1], blocks

def key_of(line):
    m = re.match(r"^\s+(\w+):", line)
    return m.group(1) if m else None

def value_of(block, key):
    for line in block:
        if key_of(line) == key:
            return line.split(":", 1)[1].strip().strip('"')
    return ""

head_a, a = split(orig_path)
head_b, b = split(cand_path)
if head_a != head_b:
    refuse("the candidate changes the ledger's header")
if [r for r, _ in a] != [r for r, _ in b]:
    refuse("the candidate adds, removes or reorders rules")
moved = []
for (rid, old), (_, new) in zip(a, b):
    if old == new:
        continue
    if len(old) != len(new):
        refuse(f"{rid} changes more than its anchor (the number of lines differs)")
    for x, y in zip(old, new):
        if x != y and key_of(x) not in ANCHOR:
            refuse(f"{rid} changes more than its anchor: {x.strip()!r} became {y.strip()!r}")
        if x != y and key_of(x) != key_of(y):
            refuse(f"{rid} changes more than its anchor")
    if value_of(old, "line_number") == value_of(new, "line_number") or value_of(old, "hash") == value_of(new, "hash"):
        refuse(f"{rid} changes its hash or its last_seen_at without moving to another line: not a re-anchor")
    moved.append((rid, value_of(new, "finding_type"), value_of(new, "filename"),
                  value_of(old, "line_number"), value_of(new, "line_number")))
if not moved:
    refuse("the candidate ledger is the committed ledger: no rule moved, so the gate fails for another reason")
if {m[0] for m in moved} != listed:
    refuse("the rules that differ (" + " ".join(sorted(m[0] for m in moved)) +
           ") are not the rules the regenerate lists as rewritten (" + " ".join(sorted(listed)) + ")")
for rid, typ, name, old, new in moved:
    print(f"{rid} {typ} {name}:{old} -> {new}")
PY
}

# One attempt on the checked-out commit. Returns 0 (done: repaired, or a newer head is green) or 11
# (the push was refused because main moved); every other end is exit 1 or 2 from refuse and die.
repair_here() {
    local head w rc
    head="$(git rev-parse HEAD)"
    w="$work/$attempt"
    mkdir -p "$w"

    # 3. The tree gate.
    without_token scripts/self-scan.sh --scope tree --mode block --out "$w/gate" >"$w/gate.log" 2>&1
    rc=$?
    cat "$w/gate.log"
    case "$rc" in
        0)
            if [ "$head" = "$sha0" ]; then
                refuse "the tree gate passes at $head although the scan of this push failed; nothing is repaired and the failure is not hidden: re-run the workflow"
            fi
            note "Main moved to $head, and its tree gate is green: nothing to repair."
            output repaired false
            return 0
            ;;
        1) ;;
        *) die "scripts/self-scan.sh exited $rc: a scan failed or a file was not fully examined (fail closed)" ;;
    esac

    # 4. The regenerate.
    without_token scripts/self-scan.sh --regenerate "$w/candidate.yaml" --out "$w/regen" >"$w/regen.log" 2>&1
    rc=$?
    cat "$w/regen.log"
    [ "$rc" -eq 0 ] || die "scripts/self-scan.sh --regenerate exited $rc"
    [ -f "$w/candidate.yaml" ] || die "--regenerate wrote no candidate ledger"
    local new renamed ambiguous rewritten
    new="$(count "$w/regen/regenerate.env" new)" || die "regenerate.env has no usable new= count"
    renamed="$(count "$w/regen/regenerate.env" renamed)" || die "regenerate.env has no usable renamed= count"
    ambiguous="$(count "$w/regen/regenerate.env" ambiguous)" || die "regenerate.env has no usable ambiguous= count"
    rewritten="$(count "$w/regen/regenerate.env" rewritten)" || die "regenerate.env has no usable rewritten= count"
    [ "$new" -eq 0 ] || refuse "$new HIGH finding(s) no ledger rule covers (listed above as new): a real new finding is a decision for a pull request, not for a repair"
    [ "$renamed" -eq 0 ] || refuse "$renamed rule(s) were renamed onto a finding in another file: a reason judged in one file is for a person to carry to another"
    [ "$ambiguous" -eq 0 ] || refuse "$ambiguous finding(s) share their text with stale rules of different reasons"

    # 5. Only re-anchored rules, then the second scan.
    local listed moved
    listed="$(awk '
        /^  rewritten:/ { on = 1; next }
        on && /^    SUP-/ { print $1; next }
        on { on = 0 }
    ' "$w/regen.log" | tr '\n' ' ')"
    if [ "$(printf '%s' "$listed" | wc -w | tr -d ' ')" != "$rewritten" ]; then
        die "the regenerate says $rewritten rule(s) were rewritten but lists '$listed'"
    fi
    moved="$(compare_ledgers "$ledger_rel" "$w/candidate.yaml" "$listed" 2>"$w/compare.err")" || refuse "$(cat "$w/compare.err")"
    without_token scripts/self-scan.sh --scope tree --mode block --suppressions "$w/candidate.yaml" --out "$w/second" >"$w/second.log" 2>&1
    rc=$?
    cat "$w/second.log"
    [ "$rc" -eq 0 ] || refuse "the candidate ledger does not make the tree gate green (self-scan exit $rc)"
    [ "$(count "$w/second/summary.env" high)" = 0 ] && [ "$(count "$w/second/summary.env" not_examined)" = 0 ] &&
        [ "$(count "$w/second/summary.env" exit)" = 0 ] || refuse "the candidate ledger leaves a HIGH finding or a file not examined"

    # 6. One commit, the ledger only.
    local n msg
    n="$(printf '%s\n' "$moved" | wc -l | tr -d ' ')"
    msg="$w/message.txt"
    {
        printf 'chore(selfscan): re-anchor %s suppression rule(s) moved by %s [skip ci]\n\n' "$n" "${head:0:12}"
        printf 'The tree self-scan gate failed at %s only because suppressed lines moved:\n' "$head"
        printf 'scripts/self-scan.sh --regenerate reported new=0, renamed=0, and the candidate ledger\n'
        printf 'scans HIGH 0 with nothing left unexamined. Only the anchor of each rule changed\n'
        printf '(hash, line_number, last_seen_at); reasons are as reviewed.\n\n'
        printf 'Rules moved (id, type, file, line before -> after):\n'
        printf '%s\n' "$moved" | head -n 200 | sed 's/^/- /'
        if [ "$n" -gt 200 ]; then printf -- '- ... and %s more\n' "$((n - 200))"; fi
        printf '\nRepaired commit: %s\nDecided in #1235 (option 2).\n' "$head"
    } >"$msg"
    cp "$w/candidate.yaml" "$ledger_rel" || die "cannot write $ledger_rel"
    git add -- "$ledger_rel" || die "git add failed"
    [ "$(git diff --cached --name-only)" = "$ledger_rel" ] || die "the staged change is not the ledger alone"
    git -c user.name="$bot_name" -c user.email="$bot_email" -c commit.gpgsign=false commit -q -F "$msg" ||
        die "git commit failed"
    [ "$(git diff --name-only HEAD^ HEAD)" = "$ledger_rel" ] || die "the commit is not the ledger alone"
    cmp -s "$ledger_rel" "$w/candidate.yaml" || die "the committed ledger is not the candidate that was scanned"

    # The push is a plain fast-forward: the remote refuses it unless main is still $head.
    local remote_main
    remote_main="$(git_remote ls-remote "$remote" refs/heads/main | cut -f1)"
    [ -n "$remote_main" ] || die "cannot read the remote main"
    if [ "$remote_main" != "$head" ]; then
        say "main moved to $remote_main while this ran; nothing is pushed"
        return 11
    fi
    if ! git_remote push "$remote" HEAD:refs/heads/main >"$w/push.log" 2>&1; then
        cat "$w/push.log"
        remote_main="$(git_remote ls-remote "$remote" refs/heads/main | cut -f1)"
        if [ -n "$remote_main" ] && [ "$remote_main" != "$head" ]; then
            say "the push was refused because main moved to $remote_main"
            return 11
        fi
        die "the push to main failed and main did not move"
    fi
    cat "$w/push.log"
    note "Ledger repaired: $n rule(s) re-anchored, committed as $(git rev-parse HEAD) on top of $head. The commit starts no workflow ([skip ci]); the candidate ledger scanned green over its parent's tree, which is this commit's tree."
    printf '%s\n' "$moved" | sed 's/^/  /'
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        { printf '| rule | type | file | line before -> after |\n|---|---|---|---|\n'
          printf '%s\n' "$moved" | sed -E 's/^(SUP-[0-9]+) ([^ ]+) (.*):([0-9]+) -> ([0-9]+)$/| \1 | \2 | \3 | \4 -> \5 |/'
          printf '\n'; } >>"$GITHUB_STEP_SUMMARY"
    fi
    output repaired true
    output commit "$(git rev-parse HEAD)"
    return 0
}

attempt=1
while :; do
    head="$(git rev-parse HEAD)"
    remote_main="$(git_remote ls-remote "$remote" refs/heads/main | cut -f1)"
    [ -n "$remote_main" ] || die "cannot read the remote main"
    if [ "$remote_main" != "$head" ]; then
        say "main is $remote_main, not $head, which this run scanned"
        if [ "$attempt" -ge "$max_attempts" ]; then
            refuse "main moved $max_attempts times while the repair ran; the run of the newest push decides"
        fi
        attempt=$((attempt + 1))
        git_remote fetch -q "$remote" main || die "cannot fetch the remote main"
        git checkout -q --detach "$(git rev-parse FETCH_HEAD)" || die "cannot move to the new main"
        continue
    fi
    repair_here
    rc=$?
    if [ "$rc" -eq 11 ]; then
        if [ "$attempt" -ge "$max_attempts" ]; then
            refuse "main moved $max_attempts times while the repair ran; the run of the newest push decides"
        fi
        attempt=$((attempt + 1))
        git_remote fetch -q "$remote" main || die "cannot fetch the remote main"
        git checkout -q --detach "$(git rev-parse FETCH_HEAD)" || die "cannot move to the new main"
        continue
    fi
    exit "$rc"
done
