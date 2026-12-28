#!/bin/sh

# Copyright 2026 Alexandre Mahdhaoui
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -eu

MODULE="${1:?module path required}"
SPEC_REL="${2:?spec path within module required}"
DEST="${3:-.forge/spec-cache}"

die() { echo "resolve-spec: $*" >&2; exit 1; }

find_workspace_root() {
    dir=$(pwd)
    while [ "$dir" != "/" ]; do
        if [ -f "$dir/forge-factory.yaml" ]; then
            printf '%s\n' "$dir"
            return 0
        fi
        dir=$(dirname "$dir")
    done
    dirname "$(pwd)"
}

WS_DIR=$(find_workspace_root)
NAME=$(basename "$MODULE")
OWNER_REPO=$(printf '%s\n' "$MODULE" | sed 's|^github.com/||')

mkdir -p "$DEST"
BASENAME=$(basename "$SPEC_REL")

if [ -d "$WS_DIR/$NAME" ]; then
    SRC="$WS_DIR/$NAME/$SPEC_REL"
    [ -f "$SRC" ] || die "$WS_DIR/$NAME is checked out but $SRC does not exist"

    cp "$SRC" "$DEST/$BASENAME"
    printf 'source=local\npath=%s\nresolved=%s\n' "$SRC" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        > "$DEST/.source"
    echo "resolve-spec: $MODULE -> local $SRC"
    exit 0
fi

FACTORY_FILE="$WS_DIR/forge-factory.yaml"
[ -f "$FACTORY_FILE" ] \
    || die "$MODULE: no sibling checkout at $WS_DIR/$NAME and no forge-factory.yaml above $(pwd) that names a register"

REGISTER_BLOCK=$(awk '
    /^register:/ { inside = 1; print; next }
    /^[A-Za-z]/ { inside = 0 }
    inside && !/^[[:space:]]*(#|$)/' "$FACTORY_FILE")
[ -n "$REGISTER_BLOCK" ] || die "$MODULE: $FACTORY_FILE has no register"

REGISTER_OWNER_REPO=$(printf '%s\n' "$REGISTER_BLOCK" | tr '\n' '|' \
    | sed -nE 's#^register:\|  url: git@github\.com:([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)\.git\|$#\1#p')
[ -n "$REGISTER_OWNER_REPO" ] || die "$MODULE: this script understands only a register with the one line '  url: git@github.com:OWNER/NAME.git', and $FACTORY_FILE says:
$REGISTER_BLOCK"

REGISTER_REPO=$(basename "$REGISTER_OWNER_REPO")
INDEX_REL="index/internal/$MODULE"

current_from_index_dir() {
    track_file=$(ls "$1"/*.json 2>/dev/null | sort -V | tail -1)
    [ -n "$track_file" ] || return 1
    sed -n 's/.*"current":"\([^"]*\)".*/\1/p' "$track_file"
}

VERSION=""
if [ -d "$WS_DIR/$REGISTER_REPO/$INDEX_REL" ]; then
    VERSION=$(current_from_index_dir "$WS_DIR/$REGISTER_REPO/$INDEX_REL") \
        || die "$MODULE has no track in the register checkout - publish it: forge-register publish internal:$MODULE <version> --provenance <revision>"
else
    VERSION=$(curl -fsSL "https://api.github.com/repos/$REGISTER_OWNER_REPO/contents/$INDEX_REL" 2>/dev/null \
        | sed -n 's/.*"download_url": *"\([^"]*\.json\)".*/\1/p' | sort -V | tail -1 \
        | xargs -r curl -fsSL 2>/dev/null \
        | sed -n 's/.*"current":"\([^"]*\)".*/\1/p') || true
    [ -n "$VERSION" ] || die "$MODULE: no sibling checkout at $WS_DIR/$NAME and the register $REGISTER_OWNER_REPO has no readable track for it"
fi

[ -n "$VERSION" ] || die "$MODULE has no adoptable version in the register"

URL="https://raw.githubusercontent.com/$OWNER_REPO/$VERSION/$SPEC_REL"

if curl -fsSL "$URL" -o "$DEST/$BASENAME" 2>/dev/null; then
    printf 'source=register-raw\nurl=%s\nversion=%s\nresolved=%s\n' \
        "$URL" "$VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DEST/.source"
    echo "resolve-spec: $MODULE -> register $VERSION via $URL"
    exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

git clone --quiet --depth 1 --branch "$VERSION" \
    "git@github.com:$OWNER_REPO.git" "$TMP/repo" 2>/dev/null \
    || die "fetching $MODULE at $VERSION: not reachable via raw or ssh (is the tag pushed?)"

[ -f "$TMP/repo/$SPEC_REL" ] \
    || die "$SPEC_REL not found in $MODULE at $VERSION"

cp "$TMP/repo/$SPEC_REL" "$DEST/$BASENAME"
printf 'source=register-ssh\nrepo=git@github.com:%s.git\nversion=%s\nresolved=%s\n' \
    "$OWNER_REPO" "$VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DEST/.source"
echo "resolve-spec: $MODULE -> register $VERSION via ssh $OWNER_REPO"
