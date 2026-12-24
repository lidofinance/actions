# Verify commit signatures

Organization-wide rulesets run this action for configured repositories, on pull requests and in the merge queue. It verifies every commit introduced by the pull request or merge group against the repository's authorized signer groups.

## Manage the policy

1. An organization admin sets the repository's `valid-signatures` custom property to the trusted signer groups, for example `["devops", "secops"]`.

   - The action reads the property through the REST API on every run, so a change applies to the next run, re-runs included.
   - A repository with no value, or an empty value, fails verification.
   - Each value must be the name of a directory under `trusted-gpg-keys/teams/`: lowercase letters, digits, `-` and `_`.
   - Define the property so that only organization actors can set it, and preferably as a multi-select whose allowed values are the signer groups.

2. Add each contributor's ASCII-armored **public** primary key at `trusted-gpg-keys/teams/<signer-group>/<member>.asc`.

   ~~~bash
   gpg --armor --export YOUR_PRIMARY_KEY_FINGERPRINT > member.asc
   ~~~

Never commit secret keys, backups, or revocation certificates. Open a pull request to validate key changes.

## Key layout

~~~
trusted-gpg-keys/
├── github/
│   └── github-web-flow.asc     # GitHub's merge-signing key, pinned in config.py
└── teams/
    ├── devops/<member>.asc     # one directory per signer group
    ├── secops/<member>.asc
    └── …
~~~

Only `teams/` holds signer groups, so a `valid-signatures` value can never select GitHub's key. The paths are defined in `src/paths.py`.

## Key policy checks

`verify_keys.py` checks the trusted keys in two modes, set by `KEY_POLICY_MODE`:

- `pull_request` (default, the **Verify keys** PR check): only problems the pull request introduces block it. Keys it adds must have an active signing subkey and use only `@lido.fi` addresses. Problems a key already had before the pull request, including expiry, are warnings.
- `audit` (the daily scheduled job): every current problem is an error, so the audit fails until the keys are fixed.

## Permissions

The workflow needs only `contents: read`. Reading custom properties needs metadata read access, which `GITHUB_TOKEN` always has.

## Merge queue

The workflow also runs on `merge_group` events. GitHub's key is accepted only for clean two-parent merges, so the merge queue must use the **Merge commit** method. With squash or rebase, GitHub creates single-parent commits that no contributor signed, and verification fails.

## Tests

The tests live in `tests/` and need `git` and `gpg`. Run them from the repository root:

~~~bash
PYTHONPATH=.github/actions/verify-commit-signatures python3 -m unittest discover --start-directory .github/actions/verify-commit-signatures/tests --pattern 'test_*.py'
~~~
