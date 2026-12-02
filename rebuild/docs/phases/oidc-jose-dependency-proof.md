# Optional OIDC JOSE dependency lock proof

2 December 2026. Prepared dependency closure only; authentication is not enabled.

## Change

The opt-in `e5-oidc` project extra declares exactly `joserfc==1.8.0` and
`cryptography==51.0.0`. Resolution constraints pin the new transitive nodes to
`cffi==2.1.1` and `pycparser==3.12`; constraints do not install packages or add
default dependencies. Default application dependencies, the dev group and the
Python3.11 requirement remain unchanged. The verifier source is separately owned
and still needs its reviewed exact-version update and actual synthetic proof.

## Actual resolution evidence

Before editing, sibling and delivery manifest SHA256 both matched
`1ac65f9e451d453211cdb11f4ea562b157b8edfad14e3c7b86cd94f3fbc69d93`;
lock SHA256 both matched
`270010db40b1a12fa4c33878dd6f22f6840ad4fb802376d5c8b5dfd8e7ff2b32`.

Existing uv0.11.25 and CPython3.11.15 were used. The sandbox attempt failed DNS
while requesting official PyPI metadata and exited1. The same narrowly scoped
command through supported network approval exited0, reporting `Resolved 30
packages in 698ms` and adding only the four named nodes. No automatic approval
denial occurred. No unchanged sandbox retry followed. HTTP retries were zero and
HTTP timeout15 seconds. The successful command was:

```text
uv lock --project <owned-project> --python <existing-CPython-3.11.15> --default-index https://pypi.org/simple --no-config --no-sources --no-cache --no-build --no-python-downloads --keyring-provider disabled --color never --no-progress
```

`--no-cache` uses temporary resolver storage. No sync, install, package import,
source build, interpreter download or test-environment mutation was performed.
The resolver used public PyPI metadata; this receipt does not assert that uv
transferred only a particular metadata representation or verified complete wheel
bytes. No artifact was installed or exercised.

One focused standard-library TOML comparison passed:26 original lock nodes became
30, no node disappeared, all25 original third-party package records and their
entire serialized blocks are byte-identical, including versions, dependencies,
artifact URLs, hashes, sizes and upload times. Only the virtual project record
changed to declare the optional extra. Lock version/revision/Python requirement
remain1/3/==3.11.*; new manifest constraints record the two transitive pins.
The default project dependency list and dev group also compare equal. This was
an inert structural check, not another resolver run or runtime test.
The first byte-block comparison helper passed bytes to `tomllib.loads` and failed
with TypeError before assertions; decoding those supplied bytes corrected the
helper, and the byte-block/default-dependency assertions then passed. The earlier
full parsed-record comparison had already passed. No product correction followed.

Resolved new dependency edges are joserfc->cryptography,
cryptography->cffi outside PyPy, and cffi->pycparser outside PyPy. pycparser has no
runtime dependency edge. All four registry sources are official PyPI. No other
node upgrade or existing artifact replacement occurred.

## Target ledger and limits

The admitted targets are CPython3.11 Windowsx86-64 and glibc Linuxx86-64. The
universal lock also records artifacts for other platforms and source archives;
their presence is not platform qualification or permission for source fallback.
Main must select compatible wheels only for the actual proof. In particular,
the primary Linux cryptography wheel below requires glibc>=2.28; the independently
listed2.34 alternative requires glibc>=2.34.

The following new lock artifact entries exactly match the previously inspected
official release ledger. These are locked published hashes, not hashes of
locally downloaded and executed wheels. [joserfc release](https://pypi.org/project/joserfc/1.8.0/#files),
[cryptography release](https://pypi.org/project/cryptography/51.0.0/#files),
[CFFI release](https://pypi.org/project/cffi/2.1.1/#files),
[pycparser release](https://pypi.org/project/pycparser/3.12/#files).

| Wheel | SHA256 |
| --- | --- |
| joserfc-1.8.0-py3-none-any.whl | `176b836ac7ed9a46a88629e24076314b475f33a75d0bad7f26146e572eed7c79` |
| cryptography-51.0.0-cp311-abi3-win_amd64.whl | `2ba0ff8bcdc3f3da7440568ae98ebd9ca66047ffc0d9d690b4caf9faa9d8154f` |
| cryptography-51.0.0-cp311-abi3-manylinux_2_28_x86_64.whl | `8fee66fa5555fb4971c199a77ef398e36c4b38c7ecf7307d3034235a49e09d55` |
| cryptography-51.0.0-cp311-abi3-manylinux_2_34_x86_64.whl (alternative) | `f757462a434cacd8ce84f669b6ff375bf4dcf15588bbba66fa8fd0ddb8b6483d` |
| cffi-2.1.1-cp311-cp311-win_amd64.whl | `42f6930c31dc7f50732c9ae793c2786c7b6b044195967bbdde40bb9be81c4cc0` |
| cffi-2.1.1-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.whl | `34e261f78cb6ceaaa36f42f2613f4380d94d9c759a9c73c769ee6e0247364632` |
| pycparser-3.12-py3-none-any.whl | `a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e` |

## Outstanding proof

cryptography51.0.0 clears the four previously recorded patch thresholds and its
release notes specify bundled OpenSSL4.1.1, meeting the published November24 and
December1 branch fixes. This is not an absence-of-vulnerabilities guarantee.
Refresh advisory checks at actual artifact admission. [Tagged changelog](https://github.com/pyca/cryptography/blob/51.0.0/CHANGELOG.rst),
[OpenSSL November24 advisory](https://openssl-library.org/news/secadv/20261124.txt),
[OpenSSL December1 advisory](https://openssl-library.org/news/secadv/20261201.txt).

Main owns subsequent independently reviewed actual proof: wheel-only target
selection, transferred-byte hashes and provenance, complete bundled notice/native
inventory, isolated imports and actual OpenSSL identification on both targets,
and positive/negative synthetic RS256 and strict claim/JSON/version behavior
through the separately updated verifier. Missing-extra refusal must remain.
Declared permissive licenses are not complete binary notice closure. No real
keys, credentials, provider, app, database, WSL or service were accessed here.
No Git action or authentication enablement occurred.
