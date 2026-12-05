#!/usr/bin/env bash
# What the plugin will and will not do when it writes its own state files.
#
#   bash state-write-safety.test.sh
#
# Needs no Seerr and no credentials -- it calls the state helpers directly.
#
# Marketplace review (2026-09-11) blocked the listing because the state writes
# used a predictable "<file>.tmp" name opened without O_NOFOLLOW or O_EXCL. Any
# process that can write into the state directory could pre-plant that exact
# name as a symlink and have the poll truncate the file it pointed at -- an
# arbitrary-write primitive in whatever account runs the widget.
#
# The three guarantees asserted here:
#   1. a planted symlink at the predictable temp name is never followed
#   2. a state file that is itself a symlink is never read through
#   3. a group- or world-writable state directory is refused outright
# plus a control proving ordinary state still round-trips, so a fix that simply
# stopped writing would fail rather than look like a pass.
#
# Marketplace review round 3 (2026-09-22): checking only the final directory
# left its parents open -- a symlink swapped in for ~/.local/state, or any other
# component, would redirect every write. The directory is now reached by walking
# the whole path one component at a time from "/", each opened O_NOFOLLOW
# relative to its parent's descriptor and owner-checked, so:
#   4. a symlink anywhere in the path is refused, not followed
#   5. a parent writable by others (without the sticky bit) is refused
# plus controls proving the normal ~/.local/state path and a sticky /tmp
# ancestor still work.
set -u

PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export XDG_STATE_HOME="$WORK/state"
STATE="$XDG_STATE_HOME/omarchy-seerr"

PASS=0
FAIL=0
check() {  # check <description> <expected> <actual>
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL %s\n     expected: %s\n     actual:   %s\n' "$1" "$2" "$3"
  fi
}

run_py() { PYTHONPATH="$PLUGIN" python3 - "$@"; }

echo "state write safety"

# ---------------------------------------------------------------- 1. temp symlink
# The attack the review named: plant the predictable temp name as a symlink to a
# file we own, then let the poll save state. The victim must come back untouched.
rm -rf "$XDG_STATE_HOME"; mkdir -p "$STATE"
printf 'original contents\n' > "$WORK/victim"
ln -s "$WORK/victim" "$STATE/endpoint.json.tmp"
run_py <<'PY' >/dev/null 2>&1
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
PY
check "planted <file>.tmp symlink is not followed" \
  "original contents" "$(cat "$WORK/victim")"

# ---------------------------------------------------------------- 2. symlinked state file
# Reading through a symlink would let anything that can write the state dir feed
# the widget a file it was never meant to read.
rm -rf "$XDG_STATE_HOME"; mkdir -p "$STATE"
printf '{"which": "planted"}\n' > "$WORK/elsewhere.json"
ln -s "$WORK/elsewhere.json" "$STATE/endpoint.json"
check "symlinked state file is not read through" \
  "default" "$(run_py <<'PY' 2>/dev/null
import poll
print(poll.load_json(poll.ENDPOINT_FILE, "default"))
PY
)"

# ---------------------------------------------------------------- 3. unsafe directory
# A world-writable state directory is exactly the precondition the attack needs.
# Refusing to write there is the fail-closed answer; state is a convenience.
rm -rf "$XDG_STATE_HOME"; mkdir -p "$STATE"; chmod 0777 "$STATE"
run_py <<'PY' >/dev/null 2>&1
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
PY
check "world-writable state dir is refused" \
  "absent" "$([ -e "$STATE/endpoint.json" ] && echo present || echo absent)"

# ---------------------------------------------------------------- 4. control
# Without this a fix that just stopped writing would pass every test above.
rm -rf "$XDG_STATE_HOME"
check "ordinary state round-trips" \
  "public" "$(run_py <<'PY' 2>/dev/null
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
print(poll.load_json(poll.ENDPOINT_FILE, {}).get("which"))
PY
)"

# No leftover temp files, or the next run inherits a name an attacker can predict.
check "no temp file left behind" \
  "0" "$(find "$STATE" -name '*.tmp*' 2>/dev/null | wc -l)"

# ---------------------------------------------------------------- 6. symlinked parent
# Round 3: the state root itself (XDG_STATE_HOME / ~/.local/state) swapped for a
# symlink. Every write would land wherever it points; it must be refused.
rm -rf "$WORK/real" "$WORK/linked"; mkdir -p "$WORK/real"; chmod 0700 "$WORK/real"
ln -s "$WORK/real" "$WORK/linked"
XDG_STATE_HOME="$WORK/linked" run_py <<'PY' >/dev/null 2>&1
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
PY
check "symlinked state root is not written through" \
  "absent" "$([ -e "$WORK/real/omarchy-seerr/endpoint.json" ] && echo present || echo absent)"

mkdir -p "$WORK/real/omarchy-seerr"; chmod 0700 "$WORK/real/omarchy-seerr"
printf '{"which": "planted"}\n' > "$WORK/real/omarchy-seerr/endpoint.json"
check "symlinked state root is not read through" \
  "default" "$(XDG_STATE_HOME="$WORK/linked" run_py <<'PY' 2>/dev/null
import poll
print(poll.load_json(poll.ENDPOINT_FILE, "default"))
PY
)"

STAGED_NAME=$(run_py <<'PY' 2>/dev/null
import poll
print(poll._staged_notify_name("0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef0123456789", 0))
PY
)
[ -n "$STAGED_NAME" ] || STAGED_NAME="missing_staged_name"
printf '{"token":"0123456789abcdef0123456789abcdef"}\n' > "$WORK/real/omarchy-seerr/$STAGED_NAME"
XDG_STATE_HOME="$WORK/linked" run_py "$STAGED_NAME" <<'PY' >/dev/null 2>&1
import os, poll, sys
poll._unlink_state_file(os.path.join(poll.STATE_DIR, sys.argv[1]))
poll._claim_staged_notify("0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef0123456789", 0)
PY
check "symlinked state root is not unlinked or claimed through" \
  "present" "$([ -e "$WORK/real/omarchy-seerr/$STAGED_NAME" ] && echo present || echo absent)"
XDG_STATE_HOME="$WORK/real" run_py "$STAGED_NAME" <<'PY' >/dev/null 2>&1
import os, poll, sys
poll._unlink_state_file(os.path.join(poll.STATE_DIR, sys.argv[1]))
PY
check "_unlink_state_file deletes regular state file inside safe dir" \
  "absent" "$([ -e "$WORK/real/omarchy-seerr/$STAGED_NAME" ] && echo present || echo absent)"

# Planted symlink at .notify_cancel.lock and symlinked state root for cancel-notify
rm -rf "$XDG_STATE_HOME"; mkdir -p "$STATE"
printf 'lock victim contents\n' > "$WORK/lock_victim"
ln -s "$WORK/lock_victim" "$STATE/.notify_cancel.lock"
OMARCHY_SEERR_CONFIG=/no/such/cfg.json bash "$PLUGIN/backend.sh" cancel-notify abcdef0123456789abcdef0123456789 1 >/dev/null 2>&1
check "cancel-notify fails on planted .notify_cancel.lock symlink" \
  "0" "$([ "$?" -ne 0 ] && echo 0 || echo 1)"
check "planted .notify_cancel.lock symlink target untouched" \
  "lock victim contents" "$(cat "$WORK/lock_victim")"
check "planted .notify_cancel.lock symlink leaves cancel marker absent" \
  "absent" "$([ -e "$STATE/notify_cancel.json" ] && echo present || echo absent)"

XDG_STATE_HOME="$WORK/linked" OMARCHY_SEERR_CONFIG=/no/such/cfg.json bash "$PLUGIN/backend.sh" cancel-notify abcdef0123456789abcdef0123456789 1 >/dev/null 2>&1
check "symlinked state root is refused by cancel-notify" \
  "0" "$([ "$?" -ne 0 ] && echo 0 || echo 1)"
check "symlinked state root creates no cancel lock or marker" \
  "absent" "$([ -e "$WORK/real/omarchy-seerr/.notify_cancel.lock" ] || [ -e "$WORK/real/omarchy-seerr/notify_cancel.json" ] && echo present || echo absent)"

# Planted symlink at posters/ dir and symlinked pending_posters.json for fetch-posters
rm -rf "$XDG_STATE_HOME"; mkdir -p "$STATE" "$WORK/poster_victim"
chmod 0700 "$XDG_STATE_HOME" "$STATE"
printf '["/a.jpg"]\n' > "$STATE/pending_posters.json"
ln -s "$WORK/poster_victim" "$STATE/posters"
OMARCHY_SEERR_CONFIG=/no/such/cfg.json bash "$PLUGIN/backend.sh" fetch-posters >/dev/null 2>&1
check "fetch-posters fails on planted posters/ symlink" \
  "0" "$([ "$?" -ne 0 ] && echo 0 || echo 1)"
check "planted posters/ symlink target untouched" \
  "empty" "$([ -z "$(ls -A "$WORK/poster_victim")" ] && echo empty || echo modified)"

rm -f "$STATE/posters" "$STATE/pending_posters.json"
printf '["/a.jpg"]\n' > "$WORK/pending_posters_victim.json"
ln -s "$WORK/pending_posters_victim.json" "$STATE/pending_posters.json"
OMARCHY_SEERR_CONFIG=/no/such/cfg.json bash "$PLUGIN/backend.sh" fetch-posters >/dev/null 2>&1
check "fetch-posters fails on symlinked pending_posters.json" \
  "0" "$([ "$?" -ne 0 ] && echo 0 || echo 1)"

XDG_STATE_HOME="$WORK/linked" OMARCHY_SEERR_CONFIG=/no/such/cfg.json bash "$PLUGIN/backend.sh" fetch-posters >/dev/null 2>&1
check "symlinked state root is refused by fetch-posters" \
  "0" "$([ "$?" -ne 0 ] && echo 0 || echo 1)"

# ---------------------------------------------------------------- 7. symlink higher up
# Not just the last parent: a symlink two levels above the state dir.
rm -rf "$WORK/up"; mkdir -p "$WORK/up/realdir/state"
ln -s "$WORK/up/realdir" "$WORK/up/alias"
XDG_STATE_HOME="$WORK/up/alias/state" run_py <<'PY' >/dev/null 2>&1
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
PY
check "symlink higher in the path is refused" \
  "absent" "$([ -e "$WORK/up/realdir/state/omarchy-seerr/endpoint.json" ] && echo present || echo absent)"

# ---------------------------------------------------------------- 8. writable parent
# A parent anyone can write (and not sticky) lets them rename our directory away
# and put their own in its place between runs.
rm -rf "$WORK/open"; mkdir -p "$WORK/open/state"; chmod 0777 "$WORK/open"
XDG_STATE_HOME="$WORK/open/state" run_py <<'PY' >/dev/null 2>&1
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
PY
check "parent writable by others is refused" \
  "absent" "$([ -e "$WORK/open/state/omarchy-seerr/endpoint.json" ] && echo present || echo absent)"
chmod 0755 "$WORK/open"

# ---------------------------------------------------------------- 9. controls
# The default location (no XDG_STATE_HOME) must still work: $HOME/.local/state,
# created on first use.
rm -rf "$WORK/home"; mkdir -p "$WORK/home"; chmod 0700 "$WORK/home"
check "default ~/.local/state still round-trips" \
  "public" "$(unset XDG_STATE_HOME; HOME="$WORK/home" run_py <<'PY' 2>/dev/null
import poll
poll.save_json(poll.ENDPOINT_FILE, {"which": "public"})
print(poll.load_json(poll.ENDPOINT_FILE, {}).get("which"))
PY
)"
check "state dir created 0700" \
  "700" "$(stat -c %a "$WORK/home/.local/state/omarchy-seerr" 2>/dev/null)"

# $WORK lives under /tmp: a root-owned sticky world-writable ancestor must be
# accepted, or the widget would refuse every normal system. (Every round-trip
# above already runs under it; asserted here explicitly.)
check "sticky root-owned ancestor accepted" \
  "1777 root" "$(stat -c '%a %U' "$(dirname "$WORK")")"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
