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

# Every verdict code and every policy parameter must appear in
# docs/concepts.md. A decision the docs cannot name is a decision nobody can
# act on.

fail=0

for term in adopted up-to-date held-worse-vector held-quarantined \
    held-canary-red pending-admission denied-over-floor denied-quarantined \
    denied-unknown-version denied-not-a-maintained-line \
    denied-security-regression denied-over-budget \
    quarantineDays admissionMaxSeverity deprecateAfterDays staleAfterDays \
    deprecatedGraceDays maxTracksPerPackage \
    track advisory deprecation request verdict; do
    if ! grep -q "$term" docs/concepts.md 2>/dev/null; then
        echo "docs/concepts.md does not mention \"$term\"" >&2
        fail=1
    fi
done

[ "$fail" -eq 0 ] && echo "every verdict code and parameter is documented"

exit "$fail"
