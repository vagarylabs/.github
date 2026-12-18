#!/usr/bin/env bash
# Fetch exactly the history a secret scan needs, and say what to scan. Called by action.yml; README.md has the contract.
#
# WHY. The scanners were already scoped to the commits an event introduces, but the checkout before them fetched EVERY
# branch, tag and blob (fetch-depth: 0). On vagary-platform that was a 182 s p50 checkout for a 1 s scan, and
# secret-scan was 31% of the light runners' minutes (execnode, 2026-10-25). This fetches only the event's commits,
# blobless, then the blobs the scanned diffs read, in one round trip.
#
# RANGE mode. A range is used only when it is PROVEN complete: the merge-base of base and head resolves, and no shallow
# boundary commit lies inside base..head. A boundary inside the range would make a scanner read that commit's whole
# tree as added, and an unresolved merge-base would let commits slip past unscanned. The range is scanned as:
#   - each non-merge commit in base..head (its added lines);
#   - each two-parent MERGE in base..head, as a local "remerge delta" commit: the automatic merge of its parents
#     (git merge-tree --write-tree, conflict markers included) -> the merge as committed. Its added lines are what the
#     merge brought that neither parent did (a conflict resolution, an "evil merge"). Plain `git log -p` shows merges
#     with no diff at all, so without this a key typed into a conflict resolution is never read;
#   - the NET change merge-base(base, head)..head, as a local commit (head's tree on top of the merge-base), so anything
#     that reaches head is read whatever the history's shape.
# These local commits are never pushed. They are reached through refs/secret-scan/leg/* (and their automatic-merge
# parents are excluded through refs/secret-scan/auto/*), so `revs` stays a short, fixed-size string.
#
# FULL mode re-fetches head's complete history WITH blobs (head only, not every branch and tag) and adds a remerge
# delta for every two-parent merge in it. It is used for anything not provable as a range:
#   - a push with no usable `before` (a new branch, all zeros) or a `before` that is not an ancestor of `after`;
#   - a base that cannot be fetched, or a merge-base that does not resolve after deepening;
#   - schedule / workflow_dispatch (the daily full sweep), and any event this script does not know.
#
# FAIL CLOSED. Every git failure stops the step. A fault of the connection is waited out first (see remote()); one that
# lasts stops the step too, and never changes the mode or what is scanned. A merge that git merge-tree cannot remerge
# (git older than 2.38, or an error) stops it too: no fallback both scanners can read exists (gitleaks 8.30.1 reads
# nothing from `--cc` output and mis-reads `--remerge-diff` paths as "b/<path>"). An octopus merge (3+ parents) has no
# remerge; it is logged, and in range mode the net change still covers it.
#
# Env: EVENT, PR_BASE, PR_HEAD, MG_BASE, MG_HEAD, PUSH_BEFORE, PUSH_AFTER (action.yml maps them from the event).
# Knobs: SCOPE_INITIAL_DEPTH (50), SCOPE_DEEPEN (200), SCOPE_DEEPEN_ROUNDS (4), SCOPE_REMOTE (origin),
#   SCOPE_RETRY_SECONDS (480: what connection faults may cost this step), SCOPE_RETRY_PAUSE (5: the first pause).
# Writes to $GITHUB_OUTPUT (else stdout): mode, head, base, merge_base, net, revs, tree_revs, reason, registry_policy.
#
# registry_policy says what the caller's accepted-live registry (.github/secret-scan-registry.json) may do in this scan:
#   sweep  a schedule or workflow_dispatch full sweep: a registered live-pending-rotation credential is a warning;
#   gate   everything else, a full-mode fallback included: the registry accepts nothing (every finding fails). The
#          registry is read from the scanned checkout, so a PR or push that fell back to full mode could otherwise
#          register the very key it adds.
set -euo pipefail

ZERO=0000000000000000000000000000000000000000
DEPTH=${SCOPE_INITIAL_DEPTH:-50}
DEEPEN=${SCOPE_DEEPEN:-200}
ROUNDS=${SCOPE_DEEPEN_ROUNDS:-4}
REMOTE=${SCOPE_REMOTE:-origin}
# Eight minutes: a cache upload on the same line fills it for four to five after every push (2026-12-18), so five would end
# too close to it.
RETRY_SECONDS=${SCOPE_RETRY_SECONDS:-480}
RETRY_PAUSE=${SCOPE_RETRY_PAUSE:-5}
NS=refs/secret-scan
LEGS="--glob=$NS/leg/* --not --glob=$NS/auto/*"
out=${GITHUB_OUTPUT:-/dev/stdout}
# git's messages are matched below, and id lists are compared, so both must not depend on the runner's language.
# A connection that carries nothing for two minutes counts as a fault; git alone sets no such limit.
export LC_ALL=C GIT_HTTP_LOW_SPEED_LIMIT=1 GIT_HTTP_LOW_SPEED_TIME=120
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

say() { echo "secret-scan scope: $*" >&2; }
die() { echo "::error::secret-scan scope: $*" >&2; exit 1; }
emit() { printf '%s\n' "$@" >> "$out"; }
is_sha() { [[ "${1:-}" =~ ^[0-9a-f]{40}$ ]]; }
shallow_file() { echo "$(git rev-parse --git-dir)/shallow"; }

# How git words a fault of the connection, not an answer from the remote ("not our ref", "Repository not found").
FAULT='Could not resolve|Failed to connect|Couldn.t connect|Connection (refused|reset|timed out|was reset|closed)'
FAULT+='|[Tt]imed out|Operation too slow|Network is unreachable|No route to host|Recv failure|Send failure|Empty reply'
FAULT+='|SSL_|gnutls|early EOF|unexpected disconnect|hung up unexpectedly|RPC failed|transfer closed'
FAULT+='|returned error: (429|5[0-9][0-9])'
net_fault() { ! grep -q 'not our ref' "$tmp/err" && grep -qE "$FAULT" "$tmp/err"; }
# git's own line for the last failure: the connection fault if there was one, else its first error.
git_line() { grep -m1 -E "$FAULT" "$tmp/err" || grep -m1 -E '^(fatal|error):' "$tmp/err" || tail -n 1 "$tmp/err"; }
no_objects() { die "could not fetch the objects the scan needs: $(git_line)"; }

# Every git command that may talk to the remote: remote <stdin file> <command...>; its output goes to $tmp/out.
# A connection fault is waited out: the SAME command runs again after 5, 10, 20, 40, then 60 s, until faults have cost
# this step RETRY_SECONDS (the job has its own time limit), and then the step fails. So a fault never reaches the
# caller, which would take it for an answer and scan something else. Any other failure is the caller's, at once.
lost=0
remote() {
  local input=$1 rc began pause=$RETRY_PAUSE
  shift
  while :; do
    rc=0
    began=$SECONDS
    "$@" < "$input" > "$tmp/out" 2> "$tmp/err" || rc=$?
    cat "$tmp/err" >&2
    if [ "$rc" -eq 0 ] || ! net_fault; then return "$rc"; fi
    lost=$((lost + SECONDS - began))
    [ "$lost" -lt "$RETRY_SECONDS" ] || no_objects
    [ $((lost + pause)) -le "$RETRY_SECONDS" ] || pause=$((RETRY_SECONDS - lost))
    say "connection fault; the same request again in ${pause}s ($lost of ${RETRY_SECONDS}s used)"
    sleep "$pause"
    lost=$((lost + pause))
    pause=$((pause * 2))
    [ "$pause" -le 60 ] || pause=60
  done
}

fetch() { remote /dev/null git fetch --quiet --no-tags --filter=blob:none "$@" "$REMOTE" "${want[@]}"; }

# A commit built locally for the scan, never pushed: a fixed identity and the source commit's date, so the same inputs
# give the same SHA in both scanner jobs. Usage: synth <tree> <unix-seconds> <subject> [-p <parent>]...
synth() {
  local tree=$1 ct=$2 msg=$3
  shift 3
  printf 'secret-scan: %s (local only, never pushed)\n' "$msg" |
    GIT_AUTHOR_NAME=secret-scan GIT_AUTHOR_EMAIL=secret-scan@localhost GIT_AUTHOR_DATE="@$ct +0000" \
      GIT_COMMITTER_NAME=secret-scan GIT_COMMITTER_EMAIL=secret-scan@localhost GIT_COMMITTER_DATE="@$ct +0000" \
      git commit-tree --no-gpg-sign "$tree" "$@"
}

# Why a remerge failed: objects that could not be fetched, a git that is too old, or else git's own words.
remerge_failed() {
  local version
  ! grep -q 'from promisor remote' "$tmp/err" || no_objects
  version=$(git version | awk '{ print $3 }')
  printf '2.38\n%s\n' "$version" | sort -VC ||
    die "git merge-tree --write-tree failed for merge $1: remerging needs git >= 2.38, this is $version"
  die "git merge-tree --write-tree failed (rc=$2) for merge $1: $(git_line)"
}

# A remerge-delta commit for every two-parent merge that `git rev-list <args>` selects.
merge_legs() {
  local list m p1 p2 extra rc tree ct auto delta updates="" n=0 oct=0 lazy=0
  [ "${SCOPE_LEG_PREFETCH:-1}" = 0 ] || prefetch_legs "$@"
  list=$(git rev-list --min-parents=2 --parents "$@")
  while read -r m p1 p2 extra; do
    [ -n "$m" ] || continue
    if [ -n "$extra" ]; then
      oct=$((oct + 1))
      say "octopus merge $m has no remerge leg (git merge-tree takes two parents)"
      continue
    fi
    rc=0
    # Lazy fetching off: prefetch_legs fetched every blob a remerge can read. A blob it missed fails THIS remerge
    # (rc 128), which then runs again with lazy fetching, so the automatic merge, and the scanned lines, never change.
    # git 2.43.0 (Ubuntu 24.04) does not know GIT_NO_LAZY_FETCH; with no protocol allowed, its lazy fetch fails at once.
    GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=none \
      git merge-tree --write-tree --no-messages --allow-unrelated-histories "$p1" "$p2" > "$tmp/out" 2> /dev/null || rc=$?
    if [ "$rc" -gt 1 ]; then
      lazy=$((lazy + 1))
      rc=0
      remote /dev/null git merge-tree --write-tree --no-messages --allow-unrelated-histories "$p1" "$p2" || rc=$?
    fi
    tree=""
    read -r tree < "$tmp/out" || true
    { [ "$rc" -le 1 ] && is_sha "$tree"; } || remerge_failed "$m" "$rc"
    ct=$(git show -s --format=%ct "$m")
    auto=$(synth "$tree" "$ct" "automatic remerge of $m")
    delta=$(synth "$(git rev-parse "$m^{tree}")" "$ct" "remerge delta of merge $m" -p "$auto")
    updates+="update $NS/auto/$m $auto"$'\n'"update $NS/leg/$m $delta"$'\n'
    n=$((n + 1))
  done <<< "$list"
  [ -z "$updates" ] || printf '%s' "$updates" | git update-ref --stdin
  say "remerged $n merge(s), $lazy with lazy fetching$([ "$oct" -eq 0 ] || echo "; $oct octopus merge(s) without a leg")"
  legs_note="$n merge(s) remerged$([ "$oct" -eq 0 ] || echo ", $oct octopus without a leg")"
}

# Fetch, in ONE round trip, every blob a remerge can read that the clone lacks. git merge-tree reads blobs only at paths
# that differ between a merge base and a parent (the content merges, and rename detection over the added and deleted
# paths), so the list is each merge's merge base(s) diffed against both parents, plus the first base against any other.
# A blob:none clone holds every tree, so listing needs no blob. Without it, merge-ort fetches lazily, one round trip per
# merge with a path changed on both sides: one more for each main merge into a long-lived branch (vagaris #1388 at
# 09b0e880c842: 47 of 84 merges; the 84 remerges themselves are 3.6 s of CPU with every blob local).
# SCOPE_LEG_PREFETCH=0 turns it off: the tests' control for the lazy fallback and its count.
prefetch_legs() {
  local m p1 p2 extra bases b0 b
  git rev-list --min-parents=2 --parents "$@" | while read -r m p1 p2 extra; do
    { [ -n "$m" ] && [ -z "$extra" ]; } || continue
    bases=$(git merge-base --all "$p1" "$p2") || continue # none: the remerge itself decides (unrelated histories)
    b0=${bases%%$'\n'*}
    for b in $bases; do
      git diff-tree -r --no-renames --no-abbrev "$b" "$p1"
      git diff-tree -r --no-renames --no-abbrev "$b" "$p2"
      [ "$b" = "$b0" ] || git diff-tree -r --no-renames --no-abbrev "$b0" "$b"
    done
  done | awk '/^:/ { if ($1 != ":160000" && $3 !~ /^0+$/) print $3; if ($2 != "160000" && $4 !~ /^0+$/) print $4 }' |
    absent > "$tmp/ids" || die "listing the blobs the remerges read failed"
  fetch_ids
  say "prefetched $(grep -c . "$tmp/ids" || true) blob(s) for the remerges"
}

# Fetch, in one round trip, every blob the scanned diffs read; else git fetches them commit by commit during the scan.
prefetch() {
  git log --raw --no-renames --no-abbrev --format= "$@" |
    awk '/^:/ { if ($1 != ":160000" && $3 !~ /^0+$/) print $3; if ($2 != "160000" && $4 !~ /^0+$/) print $4 }' |
    absent > "$tmp/ids" || die "listing the blobs the scanned diffs read failed"
  fetch_ids
}

# Of the ids on stdin, those this clone does not hold. The held ids are listed and compared, because asking git for one
# absent id makes it fetch that id, one request each (git 2.43.0 cannot be told not to). If the list of held ids were
# short, more would be asked for than needed, never less; git's "uses promisor remotes" warning says nothing new here.
absent() {
  sort -u | comm -23 - <(git cat-file --batch-all-objects --unordered --batch-check='%(objectname)' 2> /dev/null | sort -u)
}

# Fetch the objects listed in $tmp/ids, in one request, as git's own lazy fetch does: with no "have" negotiation, else
# the remote omits any object reachable from a commit we hold, wanted or not.
fetch_ids() {
  [ -s "$tmp/ids" ] || return 0
  remote "$tmp/ids" git -c fetch.negotiationAlgorithm=noop fetch --quiet --no-tags --no-write-fetch-head --stdin "$REMOTE" ||
    no_objects
}

full() {
  say "FULL history: $1"
  is_sha "${head:-}" || die "no head commit to scan"
  # Head's complete history (not every branch and tag) WITH blobs: a full sweep reads every commit's patch, and
  # trufflehog's git source clones the history, which a partial clone cannot serve. Unshallow (if shallow; the remote
  # still applies the checkout's blob filter), then fetch by id every blob still missing, in one request, and VERIFY.
  # A single `fetch --refetch --unshallow` was measured to leave blobs missing in a sparse checkout.
  if [ -f "$(shallow_file)" ]; then
    remote /dev/null git fetch --quiet --no-tags --unshallow "$REMOTE" "$head" || no_objects
  else
    remote /dev/null git fetch --quiet --no-tags "$REMOTE" "$head" || no_objects
  fi
  local missing
  git rev-list --objects --missing=print "$head" | sed -n 's/^?//p' > "$tmp/ids"
  fetch_ids
  missing=$(git rev-list --objects --missing=print "$head" | grep -c '^?' || true)
  [ "$missing" = 0 ] || die "$missing object(s) reachable from $head are still missing after the full fetch"
  if [ -f "$(shallow_file)" ] && [ "$(git rev-list "$head" | grep -cxFf "$(shallow_file)" || true)" != 0 ]; then
    die "head $head still has a shallow boundary in its history after the full fetch"
  fi
  merge_legs "$head"
  local policy=gate
  case "$event" in schedule | workflow_dispatch) policy=sweep ;; esac
  emit "mode=full" "head=$head" "revs=$head $LEGS" "tree_revs=$LEGS" "reason=$1; $legs_note" "registry_policy=$policy"
  exit 0
}

# Is base..head complete? The merge-base must resolve, and no shallow boundary commit may be in base..head.
# (grep -c reads all its input: `rev-list | grep -q` under pipefail can report SIGPIPE as "no match".)
proven() {
  git merge-base "$base" "$head" > /dev/null 2>&1 || return 1
  local sf list
  sf=$(shallow_file)
  [ -f "$sf" ] || return 0
  list=$(git rev-list "$base..$head") || return 1
  [ "$(printf '%s\n' "$list" | grep -cxFf "$sf" || true)" = 0 ]
}

# A workspace a self-hosted runner reuses may hold an earlier job's local commits; start from none.
git for-each-ref --format='delete %(refname)' "$NS/" | git update-ref --stdin

event=${EVENT:-}
base=""
head=""
case "$event" in
  pull_request | pull_request_target) base=${PR_BASE:-} head=${PR_HEAD:-} ;;
  merge_group) base=${MG_BASE:-} head=${MG_HEAD:-} ;;
  push) base=${PUSH_BEFORE:-} head=${PUSH_AFTER:-} ;;
  schedule | workflow_dispatch) head=${PUSH_AFTER:-$(git rev-parse HEAD)} && full "scheduled/dispatched full sweep ($event)" ;;
  *) head=${PUSH_AFTER:-$(git rev-parse HEAD)} && full "unknown event '${event}'" ;;
esac

is_sha "$head" || { head=$(git rev-parse HEAD) && full "no head commit in the event payload"; }
if [ "$event" = push ] && { [ -z "$base" ] || [ "$base" = "$ZERO" ]; }; then full "push with no 'before' (new branch)"; fi
is_sha "$base" || full "no base commit in the event payload"

want=("$head" "$base")
fetch --depth="$DEPTH" || full "the narrow fetch of $base and $head failed"
for _ in $(seq 1 "$ROUNDS"); do
  proven && break
  fetch --deepen="$DEEPEN" || break
done
if ! proven; then
  # One last, still-narrow attempt: full history of just these two commits (a complete clone has nothing to unshallow).
  [ ! -f "$(shallow_file)" ] || fetch --unshallow || true
  proven || full "range $base..$head not provable (merge-base unresolved)"
fi
if [ "$event" = push ] && ! git merge-base --is-ancestor "$base" "$head"; then
  full "push 'before' is not an ancestor of 'after' (force-push)"
fi

n=$(git rev-list --count "$base..$head")
mb=$(git merge-base "$base" "$head")
net=$(synth "$(git rev-parse "$head^{tree}")" "$(git show -s --format=%ct "$head")" "net change $mb..$head" -p "$mb")
git update-ref "$NS/leg/net" "$net"
prefetch "^$base" "$head" "$net"
merge_legs "^$base" "$head"
# What the legs' diffs read and neither request above brought: a merge's own resolution that only an octopus merge
# undid. The blobs git merge-tree wrote (conflict markers) are on no remote, but this clone holds them, so it does not
# ask for them. After this the scanners read everything locally.
prefetch "^$base" "--glob=$NS/leg/*" --not "--glob=$NS/auto/*"
revs="^$base $head $LEGS"
say "RANGE ${base:0:12}..${head:0:12}: $n commit(s), proven (merge-base resolved, no shallow boundary inside); $legs_note; net change ${mb:0:12}..${head:0:12} as ${net:0:12}"
emit "mode=range" "base=$base" "head=$head" "merge_base=$mb" "net=$net" "revs=$revs" "tree_revs=$revs" \
  "reason=proven range of $n commit(s); $legs_note; net change $mb..$head" "registry_policy=gate"
