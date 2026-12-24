"""Locations of the trusted public keys, and the names allowed in them."""

import re
from pathlib import Path


ACTION_DIRECTORY = Path(__file__).resolve().parent.parent

TRUSTED_KEYS_DIRECTORY = ACTION_DIRECTORY / "trusted-gpg-keys"

# Contributor keys, stored as teams/<signer-group>/<member>.asc.
TEAM_KEYS_DIRECTORY = TRUSTED_KEYS_DIRECTORY / "teams"
# Names appear in reports and workflow commands, so keep them plain.
SIGNER_GROUP = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
MEMBER = re.compile(r"[a-z0-9][a-z0-9._-]*")

# GitHub's web-flow key, trusted only for clean merges and never as a signer group.
GITHUB_WEB_FLOW_KEY_FILE = TRUSTED_KEYS_DIRECTORY / "github" / "github-web-flow.asc"
