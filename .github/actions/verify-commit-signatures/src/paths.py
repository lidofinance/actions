"""Locations of the trusted public keys, relative to the action directory."""

from pathlib import Path


ACTION_DIRECTORY = Path(__file__).resolve().parent.parent

# All trusted public keys live under this directory.
TRUSTED_KEYS_DIRECTORY = ACTION_DIRECTORY / "trusted-gpg-keys"

# Contributor keys, stored as teams/<signer-group>/<member>.asc.
TEAM_KEYS_DIRECTORY = TRUSTED_KEYS_DIRECTORY / "teams"

# GitHub's web-flow key, trusted only for clean merges and never as a signer group.
GITHUB_WEB_FLOW_KEY_FILE = TRUSTED_KEYS_DIRECTORY / "github" / "github-web-flow.asc"
