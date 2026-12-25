"""Core scrubbing engine for logscrub.

``scrub_text`` rewrites one string in a single left-to-right pass.  Every
distinct sensitive value inside a category receives a stable placeholder
(``<EMAIL_1>``, ``<EMAIL_2>``, ...) for the duration of that call, in order
of first appearance.  Identical raw values in the same category always get
the same placeholder.  The mapping exists only in local variables while the
call is running: it is never returned, logged, or written to disk.

The module is deliberately dependency-free and uses only the Python 3.10+
standard library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, FrozenSet, List, Tuple

__all__ = [
    "CATEGORIES",
    "PLACEHOLDERS",
    "RULESETS",
    "ScrubResult",
    "scrub_text",
]

# Canonical category order.  ``counts`` and JSON output always contain every
# category, including zeros, so the schema is stable across runs.
CATEGORIES: Tuple[str, ...] = (
    "private_key",
    "token",
    "url_secret",
    "credentials",
    "email",
    "phone",
    "home",
    "ip",
)

# Placeholder stem for each category.  The numeric suffix is 1-based and
# scoped to one category: <EMAIL_1> and <TOKEN_1> are independent.
PLACEHOLDERS: Dict[str, str] = {
    "private_key": "PRIVATE_KEY",
    "token": "TOKEN",
    "url_secret": "URL_SECRET",
    "credentials": "CREDENTIALS",
    "email": "EMAIL",
    "phone": "PHONE",
    "home": "HOME",
    "ip": "IP",
}

# Rule groups selectable with --rules.
_SECRET_CATEGORIES = frozenset({"private_key", "token", "url_secret", "credentials"})
_PII_CATEGORIES = frozenset({"email", "phone", "home", "ip"})
RULESETS: Dict[str, FrozenSet[str]] = {
    "all": _SECRET_CATEGORIES | _PII_CATEGORIES,
    "secrets": _SECRET_CATEGORIES,
    "pii": _PII_CATEGORIES,
}


# ---------------------------------------------------------------------------
# Patterns.  Each rule is intentionally explicit and testable.
# ---------------------------------------------------------------------------

# One or two backslashes: plain Windows paths (``C:\Users\...``) and raw
# JSON-escaped Windows paths (``C:\\Users\\...``) are both covered.
_BS = r"\\{1,2}"

_PEM_LABEL = r"[A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*"

# A complete PEM private-key block of any common label (PRIVATE KEY, RSA,
# EC, OPENSSH, ENCRYPTED, PGP ...).  The label after END must equal the label
# after BEGIN, and the body may not cross another BEGIN marker.
_PEM_COMPLETE = (
    r"(?P<pem>-----BEGIN (?P<pem_label>"
    + _PEM_LABEL
    + r")-----(?s:(?:(?!-----BEGIN ).)*?)-----END (?P=pem_label)-----)"
)

# Fallback for a truncated / unterminated block: the BEGIN line plus the
# contiguous run of base64-looking body lines or "Header: value" lines.
_PEM_OPEN = (
    r"(?P<pem_open>-----BEGIN "
    + _PEM_LABEL
    + r"-----[ \t]*(?:\r?\n[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z][A-Za-z0-9-]*:[^\r\n]*)[ \t]*)+)"
)

# URL userinfo with a scheme and a colon, e.g. https://user:pass@host/.
# The whole "user:pass@" run is replaced.  User and password stop at URL
# delimiters; a literal "@" inside a password has to be percent-encoded
# (standard URL behaviour) and is not treated as part of the password.
_CREDS = r"(?P<creds>(?<=://)[A-Za-z0-9._~%+-]+:[^\s/?#@]+@)"

# HTTP Bearer credential.  The scheme plus one space/tab is kept and only
# the credential itself is replaced.  At least 16 credential characters are
# required so ordinary prose ("Bearer authentication ...") is not matched.
_BEARER = r"(?P<bearer>(?i:Bearer)[ \t]+(?P<bearer_token>[A-Za-z0-9._~+/=-]{16,}))"

# GitHub token formats with strict lengths:
#   ghp_/gho_/ghu_/ghs_ + 36 alphanumerics
#   ghr_ + 76 alphanumerics
#   github_pat_ + 22 alphanumerics + "_" + 59 alphanumerics
_GITHUB = (
    r"(?P<github>(?<![A-Za-z0-9_])(?:gh[pous]_[A-Za-z0-9]{36}"
    r"|ghr_[A-Za-z0-9]{76}"
    r"|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?![A-Za-z0-9_]))"
)

# Signed or unsigned JWT: three base64url segments.  The first two segments
# must start with "eyJ" (base64url of '{"'), which keeps dotted version
# strings, package names and hostnames out of the match.  The signature
# segment may be empty (alg=none) and a trailing sentence period is kept.
_JWT = (
    r"(?P<jwt>(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"
    r"\.[A-Za-z0-9_-]*={0,2}(?!(?:\.[A-Za-z0-9_-])|[A-Za-z0-9_-]))"
)

# "sk-" style API keys (OpenAI legacy/project keys, Anthropic keys, ...):
# the sk- prefix, at least 20 key characters, and no token characters
# directly before or after.
_SK_KEY = r"(?P<sk_key>(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-]))"

# Query-parameter names whose values are treated as secrets.  Matched
# case-insensitively and only as a whole parameter name directly after "?"
# or "&" and directly before "=".
_URL_SECRET_NAMES = (
    r"x-amz-(?:signature|credential|security-token)"
    r"|x-goog-(?:signature|credential)"
    r"|api[_-]?key|apikey"
    r"|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token"
    r"|token|client[_-]?secret|secret"
    r"|signature|sig|password|passwd|pwd|auth|authorization"
    r"|session[_-]?id|sessionid|session|credential|credentials|key"
)

# Only the value is replaced; the "?name=" / "&name=" prefix is preserved.
# Values stop at URL delimiters, whitespace, quotes, angle brackets and
# common closing punctuation so surrounding log/JSON/Markdown syntax stays
# intact.
_URL_SECRET = (
    r"(?P<url_secret>[?&](?i:" + _URL_SECRET_NAMES + r")=[^&#\s\"'<>`)\]}]+)"
)

# Pragmatic email shape: local@label(.label)*.tld with an alphabetic TLD of
# at least two characters.  A trailing sentence period is not consumed.
_EMAIL = (
    r"(?P<email>(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-]))"
)

# POSIX home directory: /home/<user>/ (trailing slash optional at a token
# boundary).  The leading boundary keeps URL routes such as
# https://host/home/alice/ from matching, while file:///home/alice/ does.
_POSIX_HOME = (
    r"(?P<posix_home>(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+"
    r"(?:/|(?![A-Za-z0-9_.-])))"
)

# Windows home directory: <drive>:\Users\<name>\ (backslash may be doubled
# as in raw JSON logs).  A full path may contain spaces in <name>; a bare
# path without a trailing separator accepts the common [A-Za-z0-9._-] name.
_WIN_HOME = (
    r'(?P<win_home>(?<![A-Za-z0-9_])[A-Za-z]:' + _BS + r'(?i:Users)' + _BS + r"(?:"
    r'[^\\/:*?"<>|\r\n]+?' + _BS + r"|"
    r"[A-Za-z0-9._-]+(?![A-Za-z0-9._-])))"
)

# Mainland-China mobile number: exactly 11 ASCII digits, leading 1[3-9],
# not adjacent to another digit.  Explicitly not matched: +86-prefixed or
# separator-formatted numbers, landlines, and longer digit runs.
_PHONE = r"(?P<phone>(?<![0-9])1[3-9][0-9]{9}(?![0-9]))"

# IPv4 (0-255 per octet), used only when --redact-ip / redact_ip=True.
# Not adjacent to ASCII word characters or dots; a trailing sentence period,
# port, or CIDR suffix is fine.  A "v" prefix (v1.2.3.4) is not matched, but
# a bare four-part version number is indistinguishable from an IPv4 address.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = (
    r"(?P<ip>(?<![A-Za-z0-9_.])" + _OCTET + r"(?:\." + _OCTET + r"){3}"
    r"(?!\.?[0-9])(?![A-Za-z0-9_]))"
)

# Priority order for alternatives that could start at the same position.
_RULE_PARTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("private_key", (_PEM_COMPLETE, _PEM_OPEN)),
    ("credentials", (_CREDS,)),
    ("token", (_BEARER, _GITHUB, _JWT, _SK_KEY)),
    ("url_secret", (_URL_SECRET,)),
    ("email", (_EMAIL,)),
    ("home", (_POSIX_HOME, _WIN_HOME)),
    ("phone", (_PHONE,)),
    ("ip", (_IPV4,)),
)


@lru_cache(maxsize=None)
def _compile_master(enabled: FrozenSet[str]) -> "re.Pattern[str]":
    parts: List[str] = []
    for category, patterns in _RULE_PARTS:
        if category in enabled:
            parts.extend(patterns)
    if not parts:  # defensive: an empty rule set matches nothing
        return re.compile(r"(?!)")
    return re.compile("|".join(parts))


@dataclass(frozen=True)
class ScrubResult:
    """Outcome of one ``scrub_text`` call.

    ``text`` is the scrubbed body.  ``counts`` maps every category in
    :data:`CATEGORIES` to the number of occurrences replaced (including
    zeros).  Neither field contains an original sensitive value.
    """

    text: str
    counts: Dict[str, int]

    @property
    def total(self) -> int:
        """Total number of replaced occurrences across all categories."""
        return sum(self.counts.values())

    @property
    def found(self) -> bool:
        """True when at least one sensitive occurrence was replaced."""
        return self.total > 0

    def summary(self) -> Dict[str, Dict[str, int]]:
        """Return the counts-only summary used by ``--json-summary``."""
        return {"counts": {category: self.counts[category] for category in CATEGORIES}}


def scrub_text(text: str, *, rules: str = "all", redact_ip: bool = False) -> ScrubResult:
    """Replace sensitive values in ``text`` with stable placeholders.

    Parameters
    ----------
    text:
        Arbitrary Unicode text, typically log output.  It is never modified
        in place and no file is touched.
    rules:
        ``"all"`` (default), ``"secrets"`` or ``"pii"``.
    redact_ip:
        When true, IPv4 addresses are redacted too (category ``ip``).  Off by
        default so four-part version numbers are left alone.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if rules not in RULESETS:
        raise ValueError(
            "rules must be one of " + ", ".join(sorted(RULESETS)) + f"; got {rules!r}"
        )

    enabled = set(RULESETS[rules])
    if not redact_ip:
        enabled.discard("ip")
    pattern = _compile_master(frozenset(enabled))

    counts: Dict[str, int] = {category: 0 for category in CATEGORIES}
    # Identity tables live only for the duration of this call.  They are
    # intentionally not exposed on ScrubResult.
    seen: Dict[str, Dict[str, int]] = {category: {} for category in CATEGORIES}
    next_index: Dict[str, int] = {category: 0 for category in CATEGORIES}

    def placeholder_for(category: str, identity: str) -> str:
        table = seen[category]
        index = table.get(identity)
        if index is None:
            next_index[category] += 1
            index = next_index[category]
            table[identity] = index
        counts[category] += 1
        return "<{}_{}>".format(PLACEHOLDERS[category], index)

    def replace(match: "re.Match[str]") -> str:
        # Only groups belonging to the enabled rules exist on this pattern;
        # .get() returns None for every absent rule.
        found = match.groupdict()

        raw = found.get("pem")
        if raw is not None:
            # Normalise line endings for identity so the same key logged
            # with CRLF and LF shares one placeholder.
            return placeholder_for("private_key", raw.replace("\r\n", "\n"))

        raw = found.get("pem_open")
        if raw is not None:
            return placeholder_for("private_key", raw.replace("\r\n", "\n"))

        raw = found.get("creds")
        if raw is not None:
            return placeholder_for("credentials", raw)

        raw = found.get("bearer")
        if raw is not None:
            token = found.get("bearer_token") or ""
            prefix = raw[: len(raw) - len(token)]
            return prefix + placeholder_for("token", token)

        raw = found.get("github")
        if raw is not None:
            return placeholder_for("token", raw)

        raw = found.get("jwt")
        if raw is not None:
            return placeholder_for("token", raw)

        raw = found.get("sk_key")
        if raw is not None:
            return placeholder_for("token", raw)

        raw = found.get("url_secret")
        if raw is not None:
            name, _, value = raw.partition("=")
            return name + "=" + placeholder_for("url_secret", value)

        raw = found.get("email")
        if raw is not None:
            return placeholder_for("email", raw)

        raw = found.get("posix_home")
        if raw is not None:
            return placeholder_for("home", raw.rstrip("/"))

        raw = found.get("win_home")
        if raw is not None:
            # Same logical path in plain logs (C:\Users\Alice\) and raw JSON
            # (C:\\Users\\Alice\\) shares one placeholder.
            identity = raw.rstrip("\\").replace("\\\\", "\\")
            return placeholder_for("home", identity)

        raw = found.get("phone")
        if raw is not None:
            return placeholder_for("phone", raw)

        raw = found.get("ip")
        if raw is not None:
            return placeholder_for("ip", raw)

        # Unreachable: every alternative is handled above.  Returning the
        # original match unchanged is the safe fallback.
        return match.group(0)

    scrubbed = pattern.sub(replace, text)
    return ScrubResult(text=scrubbed, counts=counts)
