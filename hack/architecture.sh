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

MODULE="github.com/alexandremahdhaoui/forge-register"

fail=0

check() {
    layer="$1"
    banned="$2"
    reason="$3"

    for dir in $(find "$layer" -type d 2>/dev/null); do
        files=$(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' 2>/dev/null)
        [ -n "$files" ] || continue

        for target in $banned; do
            hits=$(grep -l "$MODULE/$target" $files 2>/dev/null || true)

            if [ -n "$hits" ]; then
                echo "$hits imports $target. $reason" >&2
                fail=1
            fi
        done
    done
}

check internal/adapter "internal/controller internal/driver" \
    "An adapter talks to the outside world. It never knows who calls it."

check internal/controller "internal/driver" \
    "A controller holds business logic. Drivers call controllers, never the reverse."

check pkg/config "internal/adapter internal/controller internal/driver internal/types" \
    "Config is plain parsing. It depends on nothing internal."

check internal/types "internal/adapter internal/controller internal/driver" \
    "Types are plain data. They depend on nothing."

for dir in $(find internal/adapter -mindepth 1 -maxdepth 1 -type d); do
    name=$(basename "$dir")
    siblings=$(find internal/adapter -mindepth 1 -maxdepth 1 -type d ! -name "$name" -exec basename {} \;)
    files=$(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go')

    for sibling in $siblings; do
        case "$sibling" in
            execadapter|fsadapter|engineadapter) continue ;;
        esac

        hits=$(grep -l "$MODULE/internal/adapter/$sibling" $files 2>/dev/null || true)

        if [ -n "$hits" ]; then
            echo "$hits imports the $sibling adapter. Adapters do not call each other." >&2
            fail=1
        fi
    done
done

# Types are plain data. A types package that reaches the filesystem, a socket,
# a process or the clock stops being data and becomes an adapter nobody can
# test without the world. Promoted from opends-core/hack/purity.sh, which
# enforces the same rule one layer lower.
BANNED='"os"|"net"|"net/http"|"os/exec"|"io/ioutil"|time\.Now|os\.Getenv'

for dir in $(find internal/types -mindepth 1 -maxdepth 1 -type d 2>/dev/null); do
    files=$(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go')
    [ -n "$files" ] || continue

    if hits=$(grep -nE "$BANNED" $files); then
        echo "$hits" >&2
        echo "types are plain data. Move this to an adapter." >&2
        fail=1
    fi
done

if [ "$fail" -eq 0 ]; then
    echo "every layer depends only on the layers below it, and types are plain data"
fi

exit "$fail"
