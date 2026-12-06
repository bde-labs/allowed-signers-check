# allowed-signers-check

Lint OpenSSH `allowed_signers` files offline for syntax errors, option issues, validity windows, namespace traps, and shadowed keys.

[![Checks](https://github.com/bde-labs/allowed-signers-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/allowed-signers-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/allowed-signers-check allowed-signers-check path/to/allowed_signers --at 20261205000000Z

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/allowed-signers-check
allowed-signers-check path/to/allowed_signers --namespace git --at 20261205000000Z

# Or clone the repository and run the module on bundled samples
git clone https://github.com/bde-labs/allowed-signers-check.git && cd allowed-signers-check
python3 -B -m allowed_signers_check samples/clean.allowed_signers --at 202612011230Z
python3 -B -m allowed_signers_check samples/warnings.allowed_signers --at 20261205000000Z
bash check
```

Example output for `samples/warnings.allowed_signers --at 20261205000000Z`:

```text
1: warning: uppercase-principal: principals matching is case-sensitive in OpenSSH
2: warning: empty-pattern: principals list contains an empty pattern that only matches an empty principal
3: warning: ca-trusts-everyone: cert-authority with bare * or *@* trusts every principal signed by the CA
4: warning: any-namespace: no namespaces= option; key also verifies file and other signature namespaces
5: warning: namespace-excludes: namespaces="file,!git" excludes target namespace "git"
6: warning: zone-less-time: valid-after has no Z or UTC suffix; ssh-keygen reads it in the verifier local time zone
6: warning: zone-less-time: valid-before has no Z or UTC suffix; ssh-keygen reads it in the verifier local time zone
7: warning: not-yet-valid: verify time is before valid-after
8: warning: expired: verify time is after valid-before; Git checks the signer-chosen commit time, so expiry is a rotation aid, not a security control
```

## Scope and non-goals

This is an offline linter for OpenSSH allowed signers files. It only reads the file and never runs `ssh-keygen`. It verifies no signatures or certificates. A clean result does not make a key trustworthy.

## CLI and exit codes

Run `python3 -B -m allowed_signers_check FILE [--namespace git] [--at YYYYMMDDHHMMSSZ] [--local-offset +HH:MM]` (or `allowed-signers-check` when installed). Flags and the file can appear in either order. The namespace defaults to `git`; `--at` sets the UTC verification time; the local offset defaults to UTC and interprets timestamps without a zone. Dates may have 8, 12, or 14 digits followed by Z or UTC for `--at`.

Findings are printed as `line: severity: rule: detail`. Exit status is 0 for clean input, 1 for findings, and 2 for command or file errors. Run `bash check` to test the project.

## Rules

| Rule | Meaning |
| --- | --- |
| line-shape | Invalid line, key type, base64, or wire header |
| missing-key | Missing key type or key blob |
| removed-keytype | DSA is no longer supported |
| key-type-mismatch | Wire type differs from the key type |
| unknown-option | Unrecognized or malformed option |
| missing-start-quote, missing-end-quote | Option value needs quotes |
| duplicate-option, unexpected-end | Repeated option or trailing comma |
| bad-time, inverted-validity | Invalid time or validity interval |
| negation-only, empty-pattern | Principal list cannot match or contains an empty pattern |
| uppercase-principal | Principal matching is case-sensitive |
| ca-trusts-everyone | CA entry trusts every principal |
| any-namespace, namespace-excludes | Namespace scope differs from the target |
| zone-less-time | Time depends on the verifier's local zone |
| not-yet-valid, expired | Entry is outside the requested verification time |
| shadowed | An earlier entry can accept the same key before restrictions apply |

## Contributing

Bug reports and synthetic fixtures are welcome. Open an [issue](https://github.com/bde-labs/allowed-signers-check/issues) or start a [discussion](https://github.com/bde-labs/allowed-signers-check/discussions). Run `bash check` from the repository root to verify all tests offline.
