"""Signature-policy constants.

The signer groups trusted for a repository are not listed here: they are read on
every run from the repository's custom property named by SIGNER_GROUPS_PROPERTY,
which only organization admins can set. Each value names a directory of public
keys under trusted-gpg-keys/teams/.
"""


# Custom property holding the repository's signer groups, e.g. ["devops", "secops"].
SIGNER_GROUPS_PROPERTY = "valid-signatures"

# Public key source: https://github.com/web-flow.gpg
GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS = frozenset({
    "5DE3E0509C47EA3CF04A42D34AEE18F83AFDEB23",
    "968479A1AFF927E37D1A566BB5690EEEBB952194",
})
