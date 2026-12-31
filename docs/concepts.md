# Concepts

The register is the catalog of adoptable package versions. A revision
(forge-ci) is proof that one tuple of commits worked; the register is what a
consumer may use, advanced only by policy. They meet in one place: a green
pipeline's release publishes a version into the register, citing the revision
that proved it.

## Records

| Record | Is |
|---|---|
| track | A maintained line of one package, named by a semver prefix: `1` for a major, `1.27` for a maintained line. One current version per track; a version belongs to its longest matching prefix. One index file per track. |
| request | The only door into the register. Untrusted input; it moves the register only by passing policy, whoever files it. A request with no reason is a config error. |
| verdict | Every decision, written with its inputs. Answering a request is writing its verdict — the transport needs no delete. |
| advisory | The current version carries a vulnerability and no fix exists upstream. An advisory pierces every pin. An answer of the feed that measured nothing never removes an advisory. |
| deprecation | Set by policy, never by hand: `no-fix` past its window, or `stale` past a successor. Each evaluation decides it again, so it ends when its cause ends. |

All three kinds travel over forge-revision-spec's get/put/list transport,
served by forge-ci's ci-state-git with `spec.kinds: [index, request, verdict]`.

## The severity vector

`(critical, high, medium, low)` — counts of known, unfixed vulnerabilities,
compared lexicographically from critical down. A critical never trades
against any number of lows; a version that fixes a high while adding a low
still wins. Unknown severity counts as high.

A register catalogs releases: a pre-release is never a candidate for
admission or upgrade, and only an exact request naming one admits it.

## Verdict codes

| Code | Means |
|---|---|
| adopted | The version entered the index. The track advanced. |
| up-to-date | Nothing newer in the track. Not upgrading is never silent. |
| held-worse-vector | The newer release is less safe than current. Staying. |
| held-quarantined | The candidate waits out its quarantine. |
| held-canary-red | The canary workspace went red; the adoption never published. |
| pending-admission | A passing version exists but is still in quarantine. |
| denied-over-floor | Every option carries a vulnerability at or above `admissionMaxSeverity`. Alternatives listed; living with one is an explicit re-request, never a default. |
| denied-quarantined | The exact version requested is still in quarantine. |
| denied-unknown-version | Upstream never released what was asked for. |
| denied-not-a-maintained-line | The prefix has had no release since a successor exists. A track is a fact about upstream; this is a pin, use a pin. |
| denied-security-regression | The track would open less safe than the default track's current. |
| denied-over-budget | The package already carries `maxTracksPerPackage` finer tracks. |

Every hold and denial carries a message and, where they exist, alternatives
the policy itself would accept — a rejection is correctable from its verdict
alone.

## Parameters

All policy knobs are register-level; a consumer can read them and can never
set them.

| Parameter | Governs |
|---|---|
| quarantineDays | How long a release bakes before an equal-safety adoption. Waived for a strictly safer version. |
| admissionMaxSeverity | The floor: nothing at or above it enters the index. |
| deprecateAfterDays | How long an advisory may stand unfixed before its track deprecates. |
| staleAfterDays | How long upstream may be silent, with a successor existing, before a track deprecates. |
| deprecatedGraceDays | How long a deprecated track resolves with a warning before it errors. |
| maxTracksPerPackage | The budget of finer tracks per package. |

## Limits of a request

forge-register asks other servers for versions and for known security problems.
Two limits end a run when such a server is silent. Both numbers are built in, and
`requests` in `forge-register.yaml` changes them:

```yaml
requests:
  timeLimit: 30s
  maxConsecutiveFailures: 3
```

| Key | Built in | Governs |
|---|---|---|
| timeLimit | 30s | The longest time that one request can take, from the question to the last byte of the answer. |
| maxConsecutiveFailures | 3 | The number of requests in a row that one server can leave without a complete answer. After this number, forge-register asks this server no more in the same run. |

A server that answers with an error, for example with the status 503, gave an answer,
so the second limit does not count this request.

What happens when the server with the known security problems gives no answer depends
on the command:

- `evaluate` prints a line that starts with `unmeasured` for each package that nobody
  checked. The line names the reason, and the exit code stays 0. An external package
  stays at its present version, also when a newer version exists. The next evaluation
  asks again.
- `process` refuses a request for a new package or for a new track. No version enters
  the index, the exit code is 1, and the request stays open. The other requests get their
  answer in the same run.
- `apply` runs `process` and then `evaluate`, also when a request stays open. The exit
  code is then 1.
- `publish` asks no server, because a version of your own packages enters by proof.

An internal package has an entry below `index/internal`. forge-register asks no public
registry about an internal package, and it asks no server with known security problems
about it. `evaluate` prints one line with the number of these packages, and their
entries in the index have the outcome `not-found`.

forge-register recognizes an internal package only by its entry in the index. A request
with the name of a private repository, for example `go:github.com/example/private`, still
sends the name to public servers when the index holds no such entry. Publish the package
before you file such a request.

`process` refuses a request for a public language when the index holds the name as an
internal package. `evaluate` stops before the first question when the index holds the
same name below a public language too. Both errors name the file to remove.

A request also stays open when the registry gives no answer or does not know the
package. An open request has no verdict code, because nobody decided about the package
yet. The error names each open request and what helps:

- Run the same command again when a server gave no answer.
- Remove the file of the request, for example `request/rust/serde/1798675200-admission.json`,
  when the answer is the same each time. An unknown package and a request that a server
  refuses are such cases.

## The two admission doors

External packages enter by **policy**: discovery, severity vector,
quarantine, canary. Internal packages enter by **proof**: `publish` records
the version with the revision id that proved it, minted by the pipeline that
released it.
