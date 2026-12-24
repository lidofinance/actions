"""Read a repository's signer groups from its GitHub custom property."""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from .commands import VerificationError


REQUEST_TIMEOUT_SECONDS = 30
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SIGNER_GROUP = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def fetch_custom_property_values(api_url: str, repository: str, token: str) -> object:
    """Fetch the repository's current custom property values from the REST API."""
    if not REPOSITORY.fullmatch(repository) or any(
        part in {".", ".."} for part in repository.split("/")
    ):
        raise VerificationError(f"invalid GITHUB_REPOSITORY value: {repository!r}")
    if not token:
        raise VerificationError("GITHUB_TOKEN is required to read repository custom properties")
    parsed = urllib.parse.urlsplit(api_url)
    if not (parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS)):
        raise VerificationError(f"GITHUB_API_URL must be an HTTPS URL: {api_url!r}")

    owner, name = repository.split("/")
    url = (
        f"{api_url.rstrip('/')}/repos/{urllib.parse.quote(owner, safe='')}/"
        f"{urllib.parse.quote(name, safe='')}/properties/values"
    )
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "verify-commit-signatures",
        },
    )
    # urllib copies ordinary headers onto redirected requests, even to another
    # host. An unredirected header is sent only to the URL built above, so a
    # redirect fails closed (401/404) instead of forwarding the token.
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            body = response.read()
    except urllib.error.HTTPError as error:
        raise VerificationError(
            f"cannot read custom properties of {repository}: HTTP {error.code} {error.reason}"
        ) from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise VerificationError(f"cannot read custom properties of {repository}: {error}") from error
    try:
        return json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(
            f"custom properties of {repository} are not valid JSON"
        ) from error


def parse_signer_groups(entries: object, property_name: str, repository: str) -> tuple[str, ...]:
    """Extract and validate signer-group names from a custom property listing."""
    if not isinstance(entries, list):
        raise VerificationError(f"unexpected custom property response for {repository}")
    values = [
        entry.get("value")
        for entry in entries
        if isinstance(entry, dict) and entry.get("property_name") == property_name
    ]
    if not values or values[0] is None:
        raise VerificationError(
            f"repository {repository} has no {property_name!r} custom property; "
            "an organization admin must set it to the trusted signer groups"
        )
    if len(values) > 1:
        raise VerificationError(f"custom property {property_name!r} is listed more than once")

    value = values[0]
    if isinstance(value, str):
        groups = [value]
    elif isinstance(value, list) and all(isinstance(group, str) for group in value):
        groups = value
    else:
        raise VerificationError(
            f"custom property {property_name!r} must be a string or a list of strings"
        )
    if not groups:
        raise VerificationError(f"custom property {property_name!r} of {repository} is empty")
    for group in groups:
        if not SIGNER_GROUP.fullmatch(group):
            raise VerificationError(
                f"custom property {property_name!r} contains an invalid signer group {group!r}"
            )
    return tuple(dict.fromkeys(groups))
