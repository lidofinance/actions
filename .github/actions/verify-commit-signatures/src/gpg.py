"""Execute GnuPG operations and parse its machine-readable output."""

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .commands import VerificationError, run_command
from .paths import MEMBER, SIGNER_GROUP


FINGERPRINT = re.compile(r"[0-9A-F]{40}")
PUBLIC_KEY_BLOCK = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n.*?"
    r"\r?\n-----END PGP PUBLIC KEY BLOCK-----",
    re.DOTALL,
)
PRIVATE_KEY_MARKERS = (
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "-----BEGIN PGP SECRET KEY BLOCK-----",
)
C_STRING_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


@dataclass
class Key:
    """Fields GnuPG lists for both primary keys and subkeys."""

    fingerprint: str
    algorithm: int | None
    validity: str
    created: int | None
    expires: int | None
    capabilities: str
    bits: int | None = None
    curve: str = ""

    @property
    def can_sign(self) -> bool:
        # Lowercase letters are this key's own capabilities; a primary key also
        # lists uppercase letters for what the whole key, subkeys included, can do.
        return "s" in self.capabilities


@dataclass
class Subkey(Key):
    @property
    def can_encrypt(self) -> bool:
        return "e" in self.capabilities


@dataclass
class PrimaryKey(Key):
    uids: set[str] = field(default_factory=set)
    revoked_uids: set[str] = field(default_factory=set)
    subkeys: list[Subkey] = field(default_factory=list)


def unescape_gpg_colon_field(value: str) -> str:
    """Decode GnuPG's C-style escapes in a colon-listing text field."""
    def replace_escape(match: re.Match[str]) -> str:
        hexadecimal = match.group(1)
        return chr(int(hexadecimal, 16)) if hexadecimal else C_STRING_ESCAPES[match.group(2)]

    return re.sub(
        r"\\(?:x([0-9A-Fa-f]{2})|([abfnrtv\\'\"?]))",
        replace_escape,
        value,
    )


def key_fields(fields: list[str]) -> dict[str, object]:
    """Read the attributes of a "pub" or "sub" record; its "fpr" record follows."""
    return {
        "fingerprint": "",
        "algorithm": int(fields[3] or 0) or None,
        "validity": fields[1].lower(),
        "created": int(fields[5] or 0) or None,
        "expires": int(fields[6] or 0) or None,
        "capabilities": fields[11],
        "bits": int(fields[2] or 0) or None,
        "curve": fields[16].lower(),
    }


def parse_gpg_key_listing(source: Path, output: str) -> list[PrimaryKey]:
    """Parse GnuPG's documented --with-colons listing format."""
    keys: list[PrimaryKey] = []
    pending: Key | None = None  # the key whose "fpr" record comes next

    # GnuPG escapes control bytes in UIDs, but not U+2028 or U+0085, which
    # str.splitlines() would treat as line breaks.
    for line in output.split("\n"):
        # Field 17 (index 16) holds the curve name of ECC keys.
        fields = (line.split(":") + [""] * 17)[:17]
        record = fields[0]
        if record in {"sec", "ssb"}:
            raise VerificationError(f"{source}: must not contain private key material", source)
        if record == "pub":
            pending = PrimaryKey(**key_fields(fields))
            keys.append(pending)
        elif record == "sub":
            if not keys:
                raise VerificationError(f"{source}: found a subkey before a primary key", source)
            pending = Subkey(**key_fields(fields))
            keys[-1].subkeys.append(pending)
        elif record == "fpr" and pending is not None:
            pending.fingerprint = fields[9].upper()
            pending = None
        elif record == "uid" and keys:
            uid = unescape_gpg_colon_field(fields[9])
            keys[-1].uids.add(uid)
            if fields[1].lower() == "r":
                keys[-1].revoked_uids.add(uid)

    if not keys:
        raise VerificationError(f"{source}: contains no public OpenPGP primary key", source)
    for primary in keys:
        if not FINGERPRINT.fullmatch(primary.fingerprint):
            raise VerificationError(f"{source}: primary key has no valid fingerprint", source)
        if any(not FINGERPRINT.fullmatch(subkey.fingerprint) for subkey in primary.subkeys):
            raise VerificationError(f"{source}: subkey has no valid fingerprint", source)
    return keys


def find_public_key_files(key_root: Path) -> list[Path]:
    """Find and validate public-key exports stored as <group>/<member>.asc."""
    files = sorted(source for source in key_root.rglob("*.asc") if source.is_file())
    for source in files:
        parts = source.relative_to(key_root).parts
        if len(parts) != 2 or not SIGNER_GROUP.fullmatch(parts[0]) or not MEMBER.fullmatch(source.stem):
            # repr() keeps a hostile file name from adding lines to the report.
            raise VerificationError(
                f"{source.as_posix()!r}: public keys must be stored as teams/<signer-group>/<member>.asc, "
                f"with <signer-group> matching {SIGNER_GROUP.pattern} and <member> matching {MEMBER.pattern}",
                source,
            )
    if not files:
        raise VerificationError(f"{key_root}: contains no ASCII-armored public keys")
    return files


def parse_public_key_files(files: list[Path]) -> dict[Path, list[PrimaryKey]]:
    """Parse public-key exports without using ambient GnuPG state."""
    keys_by_file: dict[Path, list[PrimaryKey]] = {}
    with tempfile.TemporaryDirectory(prefix="gpg-key-policy-") as temporary:
        gpg_home = Path(temporary) / "gnupg"
        gpg_home.mkdir(mode=0o700)
        for source in files:
            try:
                # Read bytes so the checks below see the same line endings as gpg.
                contents = source.read_bytes().decode("ascii")
            except (OSError, UnicodeDecodeError) as error:
                raise VerificationError(
                    f"{source}: must contain only ASCII-armored public keys", source
                ) from error
            if any(marker in contents for marker in PRIVATE_KEY_MARKERS):
                raise VerificationError(f"{source}: must not contain private key material", source)
            blocks = PUBLIC_KEY_BLOCK.findall(contents)
            if not blocks or PUBLIC_KEY_BLOCK.sub("", contents).strip():
                raise VerificationError(
                    f"{source}: must contain only ASCII-armored public keys", source
                )
            result = run_command(
                "gpg", "--batch", "--no-options", "--no-tty", "--homedir", str(gpg_home),
                "--with-colons", "--show-keys", str(source), check=False,
            )
            if result.returncode:
                raise VerificationError(f"cannot read public key {source}: {result.stderr.strip()}", source)
            keys_by_file[source] = parse_gpg_key_listing(source, result.stdout)
    return keys_by_file
