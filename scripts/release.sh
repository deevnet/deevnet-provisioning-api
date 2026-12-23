#!/usr/bin/env bash
# make release: one step from merged work to the substrate running it.
#
# Run it from the Builder. It works out where the release stands and carries it
# on, so running it again after a stop resumes at the step it stopped on:
#
#   1. Release notes: `## Unreleased` becomes `## X.Y.Z (today)` on a branch,
#      and its pull request opens beside a deevnet.mgmt pull request that pins
#      the API and the log writer to vX.Y.Z. It waits for both to be merged.
#   2. Tag: vX.Y.Z on the release's merge commit, after vet and test pass there.
#   3. Stage: the image and every binary this repository builds, from the tag.
#   4. Deploy: the log writer, then the API (which needs OpenBao open), then a
#      check that the API answers /version with vX.Y.Z, discovery, and a fresh
#      update scan.
#
# A release whose notes have an `### Upgrading` section stops before step 1:
# it may need a change record. UPGRADING_OK=1 carries on.
#
# VERSION=X.Y.Z names the release; by default the next minor. DRY_RUN=1 says
# what it would do and does nothing.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
REPO=deevnet/deevnet-provisioning-api
MGMT_REPO=deevnet/ansible-collection-deevnet.mgmt
MGMT_DIR=$(cd "${MGMT_DIR:-../ansible-collection-deevnet.mgmt}" && pwd)
INVENTORY_DIR=$(cd "${INVENTORY_DIR:-../ansible-inventory-deevnet.mobile}" && pwd)
BUILDER_DIR=$(cd "${BUILDER_DIR:-../ansible-collection-deevnet.builder}" && pwd)
ARTIFACTS_ROOT=${ARTIFACTS_ROOT:-/srv/deevnet-http}
PUBLIC_URL=${PUBLIC_URL:-https://api.mobile.deevnet.net}
WAIT_SECS=${WAIT_SECS:-28800}
DRY_RUN=${DRY_RUN:-0}
UPGRADING_OK=${UPGRADING_OK:-0}

API_PIN_FILE=roles/deevnet_api/defaults/main.yml
LOG_PIN_FILE=roles/victorialogs/defaults/main.yml

say() { printf '\n== %s\n' "$*"; }
die() { printf 'release: %s\n' "$*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '   would run: %s\n' "$*"; else "$@"; fi; }

# --- Where the release stands ------------------------------------------------

command -v gh >/dev/null || die "gh is needed"
[ -z "$(git status --porcelain)" ] || die "this tree has uncommitted changes; commit or stash them first"
git fetch -q origin --tags --prune

MAIN_LOG=$(git show origin/main:CHANGELOG.md)
# The body of `## Unreleased` on main, blank lines dropped.
UNRELEASED=$(awk '/^## Unreleased/{on=1; next} /^## /{on=0} on && NF' <<<"$MAIN_LOG")
LATEST=$(grep -m1 -oE '^## [0-9]+\.[0-9]+\.[0-9]+ ' <<<"$MAIN_LOG" | awk '{print $2}')
[ -n "$LATEST" ] || die "no released version found in CHANGELOG.md on main"

if [ -n "${VERSION:-}" ]; then
  VERSION=${VERSION#v}
elif [ -n "$UNRELEASED" ]; then
  IFS=. read -r MA MI _ <<<"$LATEST"; VERSION="$MA.$((MI + 1)).0"
else
  VERSION=$LATEST
fi
TAG=v$VERSION
grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' <<<"$VERSION" || die "VERSION=$VERSION is not X.Y.Z"

RELEASED=0; grep -qE "^## $VERSION \(" <<<"$MAIN_LOG" && RELEASED=1
TAGGED=0; git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && TAGGED=1
echo "release $TAG: notes on main $([ $RELEASED = 1 ] && echo yes || echo no), tagged $([ $TAGGED = 1 ] && echo yes || echo no)"

pr_state() { gh pr view "$1" --repo "$2" --json state -q .state 2>/dev/null || echo NONE; }

wait_merged() { # branch repo what
  local waited=0 state
  while :; do
    state=$(pr_state "$1" "$2")
    case $state in
      MERGED) echo "   $3: merged"; return 0 ;;
      CLOSED) die "$3 ($2, $1) was closed without merging" ;;
      NONE) [ "$DRY_RUN" = 1 ] && { echo "   $3: would be opened, then waited on"; return 0; }
            die "$3: no pull request for $1 in $2" ;;
    esac
    [ "$DRY_RUN" = 1 ] && { echo "   $3: $state, would wait for its merge"; return 0; }
    [ "$waited" -ge "$WAIT_SECS" ] && die "$3 not merged after ${WAIT_SECS}s; run make release again once it is"
    [ "$waited" = 0 ] && echo "   waiting for $3 to be merged: $(gh pr view "$1" --repo "$2" --json url -q .url)"
    sleep 30; waited=$((waited + 30))
  done
}

# --- 1. Release notes, and the pin --------------------------------------------

API_BRANCH=release-$VERSION
PIN_BRANCH=release-api-$TAG

if [ $RELEASED = 0 ]; then
  say "1. Release notes for $VERSION"
  [ -n "$UNRELEASED" ] || die "nothing under ## Unreleased on main to release"
  if grep -q '^### Upgrading' <<<"$UNRELEASED" && [ "$UPGRADING_OK" != 1 ]; then
    die "the notes have an ### Upgrading section: decide whether this deploy needs a change record, then run again with UPGRADING_OK=1"
  fi
  SUMMARY=${SUMMARY:-$(grep -m1 -oE '^- \*\*[^*]+\*\*' <<<"$UNRELEASED" | sed -E 's/^- \*\*//; s/\*\*$//; s/\.$//')}
  SUMMARY=$(sed -E 's/^(.)/\L\1/' <<<"$SUMMARY")
  echo "   $(wc -l <<<"$UNRELEASED") lines of notes; commit: Release $VERSION: $SUMMARY"

  if [ "$(pr_state "$API_BRANCH" "$REPO")" = NONE ]; then
    WT=$(mktemp -d); trap 'git worktree remove --force "$WT" 2>/dev/null || true' EXIT
    run git worktree add -q -B "$API_BRANCH" "$WT" origin/main
    if [ "$DRY_RUN" != 1 ]; then
      sed -i "0,/^## Unreleased\$/s//## Unreleased\n\n## $VERSION ($(date -u +%F))/" "$WT/CHANGELOG.md"
      git -C "$WT" commit -q -am "Release $VERSION: $SUMMARY"
      git -C "$WT" push -q -u origin "$API_BRANCH"
      (cd "$WT" && gh pr create --repo "$REPO" --base main --head "$API_BRANCH" \
        --title "Release $VERSION" --body "Release $VERSION: $SUMMARY. Opened by \`make release\`, which tags, stages and deploys it once this and its pin in deevnet.mgmt are merged.")
    fi
    run git worktree remove --force "$WT"; rmdir "$WT" 2>/dev/null || true; trap - EXIT
  else
    echo "   the release pull request is already open"
  fi

  if [ "$(pr_state "$PIN_BRANCH" "$MGMT_REPO")" = NONE ]; then
    git -C "$MGMT_DIR" fetch -q origin
    WT=$(mktemp -d); trap 'git -C "$MGMT_DIR" worktree remove --force "$WT" 2>/dev/null || true' EXIT
    run git -C "$MGMT_DIR" worktree add -q -B "$PIN_BRANCH" "$WT" origin/main
    if [ "$DRY_RUN" != 1 ]; then
      sed -i -E "s/^deevnet_api_version: \"v[0-9.]+\"/deevnet_api_version: \"$TAG\"/" "$WT/$API_PIN_FILE"
      sed -i -E "s/^victorialogs_writer_binary: deevnet-log-user-v[0-9.]+\$/victorialogs_writer_binary: deevnet-log-user-$TAG/" "$WT/$LOG_PIN_FILE"
      grep -q "^deevnet_api_version: \"$TAG\"" "$WT/$API_PIN_FILE" || die "the API pin was not found in $API_PIN_FILE"
      grep -q "^victorialogs_writer_binary: deevnet-log-user-$TAG\$" "$WT/$LOG_PIN_FILE" || die "the log writer pin was not found in $LOG_PIN_FILE"
      git -C "$WT" commit -q -am "Deevnet API and log writer $TAG"
      git -C "$WT" push -q -u origin "$PIN_BRANCH"
      (cd "$WT" && gh pr create --repo "$MGMT_REPO" --base main --head "$PIN_BRANCH" \
        --title "Deevnet API and log writer $TAG" --body "Pins \`deevnet_api_version\` and \`victorialogs_writer_binary\` to $TAG, the release in $REPO's pull request from \`$API_BRANCH\`. Opened by \`make release\`, which deploys them once both are merged.")
    else
      echo "   would pin deevnet_api_version and victorialogs_writer_binary to $TAG in a deevnet.mgmt pull request"
    fi
    run git -C "$MGMT_DIR" worktree remove --force "$WT"; rmdir "$WT" 2>/dev/null || true; trap - EXIT
  else
    echo "   the pin pull request is already open"
  fi

  wait_merged "$API_BRANCH" "$REPO" "the release pull request"
  wait_merged "$PIN_BRANCH" "$MGMT_REPO" "the pin pull request"
  [ "$DRY_RUN" = 1 ] && { echo; echo "dry run: stops here; after the merges it tags, stages and deploys"; exit 0; }
  git fetch -q origin --tags
  git show origin/main:CHANGELOG.md | grep -qE "^## $VERSION \(" || die "main does not have the $VERSION notes yet"
fi

# --- 2. Tag ---------------------------------------------------------------------

if [ $TAGGED = 0 ]; then
  say "2. Tag $TAG"
  TARGET=$(gh pr view "$API_BRANCH" --repo "$REPO" --json mergeCommit -q .mergeCommit.oid 2>/dev/null || true)
  [ -n "$TARGET" ] || TARGET=$(git log origin/main --format=%H -S"## $VERSION (" -- CHANGELOG.md | tail -1)
  [ -n "$TARGET" ] || die "cannot find the commit that released $VERSION"
  echo "   on $(git log -1 --format='%h %s' "$TARGET")"
  WT=$(mktemp -d); trap 'git worktree remove --force "$WT" 2>/dev/null || true' EXIT
  run git worktree add -q --detach "$WT" "$TARGET"
  run make -C "$WT" vet test
  run git worktree remove --force "$WT"; rmdir "$WT" 2>/dev/null || true; trap - EXIT
  run git tag -a "$TAG" -m "Release $VERSION" "$TARGET"
  run git push -q origin "$TAG"
fi

# --- 3. Stage -------------------------------------------------------------------

IMAGE_TAR=$ARTIFACTS_ROOT/container-images/deevnet-api/deevnet-api-$TAG.tar
LOG_BIN=$ARTIFACTS_ROOT/binaries/deevnet-log-user/deevnet-log-user-$TAG
if [ -e "$IMAGE_TAR" ] && [ -e "$LOG_BIN" ]; then
  echo "   $TAG is already staged"
else
  say "3. Stage $TAG"
  WT=$(mktemp -d); trap 'git worktree remove --force "$WT" 2>/dev/null || true' EXIT
  run git worktree add -q --detach "$WT" "$TAG"
  run make -C "$WT" stage stage-writer stage-log-writer stage-pi stage-vm ARTIFACTS_ROOT="$ARTIFACTS_ROOT"
  run git worktree remove --force "$WT"; rmdir "$WT" 2>/dev/null || true; trap - EXIT
fi

# --- 4. Deploy ------------------------------------------------------------------

say "4. Deploy $TAG"
[ "$(pr_state "$PIN_BRANCH" "$MGMT_REPO")" = NONE ] || wait_merged "$PIN_BRANCH" "$MGMT_REPO" "the pin pull request"
for d in "$MGMT_DIR" "$INVENTORY_DIR"; do
  [ "$(git -C "$d" branch --show-current)" = main ] || die "$d is not on main; switch it to main and run again"
  # The inventory's vault files are decrypted while the operator works: not a change.
  [ -z "$(git -C "$d" status --porcelain --untracked-files=no -- . ':(exclude)**/vault.yml')" ] \
    || die "$d has uncommitted changes; commit or stash them and run again"
  run git -C "$d" pull -q --ff-only
done
grep -q "^deevnet_api_version: \"$TAG\"" "$MGMT_DIR/$API_PIN_FILE" || [ "$DRY_RUN" = 1 ] \
  || die "deevnet.mgmt main does not pin the API to $TAG yet"

RUNNING=$(curl -sf -m 10 "$PUBLIC_URL/version" | sed -nE 's/.*"version":"([^"]+)".*/\1/p' || true)
if [ "$RUNNING" = "$TAG" ]; then
  echo "   the API already answers $TAG"
else
  cd "$MGMT_DIR"
  run make install-dev
  run ansible-playbook playbooks/site.yml --tags log-store
  # Read whole, then matched: a grep -q that quits early fails the pipe under pipefail.
  BAO=$( [ "$DRY_RUN" = 1 ] && echo "is OPEN (dry run)" || make bao-status 2>&1 || true)
  if ! grep -q 'is OPEN' <<<"$BAO"; then
    echo
    echo "OpenBao is sealed, and the API's deploy writes its credentials there."
    echo "Open a work session (make bao-open in deevnet.mgmt), run make release again, then make bao-close."
    exit 0
  fi
  run ansible-playbook playbooks/site.yml --tags deevnet-api
  cd "$ROOT"
  if [ "$DRY_RUN" != 1 ]; then
    RUNNING=$(curl -sf -m 10 "$PUBLIC_URL/version" | sed -nE 's/.*"version":"([^"]+)".*/\1/p' || true)
    [ "$RUNNING" = "$TAG" ] || die "the API answers ${RUNNING:-nothing} on $PUBLIC_URL/version, not $TAG"
    echo "   $PUBLIC_URL/version answers $TAG"
  fi
fi

# The watcher reads running versions from the newest discovery report, so the
# site is read again first; unreachable hosts elsewhere don't stop the release.
run make -C "$MGMT_DIR" discover >/dev/null 2>&1 || echo "   make discover reported failures elsewhere; the API's host is checked below"
run make -C "$BUILDER_DIR" update-watch-now >/dev/null
echo
echo "released $TAG: tagged, staged and running. If you opened OpenBao for this, make bao-close."
