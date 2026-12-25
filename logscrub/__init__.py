"""logscrub: redact secrets and PII from logs before sharing them.

Public API::

    from logscrub import scrub_text

    result = scrub_text("mail alice@example.com")
    result.text      # 'mail <EMAIL_1>'
    result.counts    # {'private_key': 0, ..., 'email': 1, ...}
    result.total     # 1
    result.summary() # {'counts': {...}}

The package is zero-dependency and pure standard library (Python 3.10+).
"""

from .core import CATEGORIES, PLACEHOLDERS, RULESETS, ScrubResult, scrub_text

__all__ = [
    "CATEGORIES",
    "PLACEHOLDERS",
    "RULESETS",
    "ScrubResult",
    "scrub_text",
    "__version__",
]

__version__ = "0.1.0"
