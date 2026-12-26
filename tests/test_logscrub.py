"""Test suite for logscrub.

Everything here is synthetic: token-shaped fixtures are deliberately fake,
non-functional strings assembled for pattern tests.  No real credential,
private key, phone number or mailbox is embedded in this repository.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from logscrub import CATEGORIES, PLACEHOLDERS, RULESETS, scrub_text  # noqa: E402

# ---------------------------------------------------------------------------
# Synthetic fixtures (not real secrets).
# ---------------------------------------------------------------------------

GH_BODY = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # 36 characters
GH_CLASSIC = "ghp_" + GH_BODY
GH_PAT = "github_pat_" + "A" * 22 + "_" + "B" * 59
GH_REFRESH = "ghr_" + "R" * 76

SK = "sk-" + "K7mNpQ2rStUvWxYz0123456789AbCdEf"
SK_PROJ = "sk-proj-" + "Zj8Yx7Wv6Ut5Sr4Qp3On2Ml1Kj0Hi9Gf"
SK_ANT = "sk-ant-api03-" + "QwErTyUiOpAsDfGhJkLzXcVbNm1234567890qwerty"

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJsb2dzY3J1Yi1maXh0dXJlIn0."
    "c2lnbmF0dXJlLWZha2UtZm9yLXRlc3Rz"
)
JWT_OTHER = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJ1c2VyIjoic2Vjb25kLWZpeHR1cmUifQ."
    "ZmFrZS1zaWduYXR1cmUtc2Vjb25k"
)
JWT_UNSIGNED = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJsb2dzY3J1YiJ9."

PEM_BODY = (
    "MIIFakeKeyMaterialForTestsOnly0000000000000000000000000000000001\n"
    "Q2FkZUZha2VLZXlNYXRlcmlhbEZvclRlc3RzT25seTAwMDAwMDAwMDAwMDAwMDAy"
)
PEM_BODY_OTHER = "MIIOtherFakeKeyMaterialForTestsOnly000000000000000000000000003"


def make_pem(label: str = "PRIVATE KEY", body: str = PEM_BODY) -> str:
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def zero_counts():
    return {category: 0 for category in CATEGORIES}


# ---------------------------------------------------------------------------
# Library: scrub_text
# ---------------------------------------------------------------------------


class CleanInputTests(unittest.TestCase):
    def test_clean_log_is_unchanged(self):
        text = (
            "2026-12-26 02:00:01 INFO server v1.2.3 started on port 8080\n"
            "2026-12-26 02:00:02 DEBUG release 3.10.13 build 1.2.3.4; user@localhost\n"
            "GET https://example.test/home/landing?page=2&sort=asc&version=2.0.0\n"
            "sha256=deadbeef0123456789 tabbed\tline\n"
        )
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertFalse(result.found)
        self.assertEqual(result.total, 0)
        self.assertEqual(result.counts, zero_counts())

    def test_empty_and_whitespace_only_input(self):
        for text in ("", "\n", " \t\r\n  \n"):
            with self.subTest(text=text):
                result = scrub_text(text)
                self.assertEqual(result.text, text)
                self.assertEqual(result.counts, zero_counts())
                self.assertFalse(result.found)

    def test_version_and_urlsafe_values_are_not_mistaken_for_secrets(self):
        text = (
            "GET /v1.2.3/releases?version=1.2.3&build=20261226&track=stable HTTP/1.1\n"
            "python3.10 -m pip install pkg==2.4.1 openssl-3.0.13 tls1.3 a.b.c\n"
            "image=example/app:1.2.3-rc.1@sha256:0123456789abcdef0123456789abcdef\n"
            "host app.example.com 10.0.0.1 1.2.3.4\n"
        )
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertFalse(result.found)


class EmailTests(unittest.TestCase):
    def test_emails_redacted_with_stable_numbering(self):
        result = scrub_text(
            "from alice@example.com to bob@example.org, cc alice@example.com"
        )
        self.assertEqual(result.text, "from <EMAIL_1> to <EMAIL_2>, cc <EMAIL_1>")
        self.assertEqual(result.counts["email"], 3)
        self.assertEqual(result.total, 3)
        self.assertNotIn("alice@example.com", result.text)
        self.assertNotIn("bob@example.org", result.text)

    def test_email_shape_and_trailing_punctuation(self):
        result = scrub_text(
            "contact alice@example.com. Or alice+logs@mail.example.co.uk, not alice@localhost."
        )
        self.assertEqual(
            result.text, "contact <EMAIL_1>. Or <EMAIL_2>, not alice@localhost."
        )
        self.assertEqual(result.counts["email"], 2)

    def test_non_email_at_forms_are_untouched(self):
        text = (
            "@scope/pkg alice@localhost foo@bar @example.com not-an-email@@example.com"
        )
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["email"], 0)


class PhoneTests(unittest.TestCase):
    def test_chinese_mobile_numbers_redacted_with_stable_numbering(self):
        result = scrub_text("手机 13812345678，备用 19900001111；再次 13812345678")
        self.assertEqual(result.text, "手机 <PHONE_1>，备用 <PHONE_2>；再次 <PHONE_1>")
        self.assertEqual(result.counts["phone"], 3)

    def test_phone_requires_exact_11_digits_and_digit_boundaries(self):
        text = (
            "bad 12812345678 23812345678 1381234567 138123456789 013812345678 "
            "ok 13812345678abc tel:13812345678."
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "bad 12812345678 23812345678 1381234567 138123456789 013812345678 "
            "ok <PHONE_1>abc tel:<PHONE_1>.",
        )
        self.assertEqual(result.counts["phone"], 2)


class GitHubTokenTests(unittest.TestCase):
    def test_classic_token_prefixes(self):
        for prefix in ("ghp_", "gho_", "ghu_", "ghs_"):
            with self.subTest(prefix=prefix):
                token = prefix + GH_BODY
                result = scrub_text(f"token {token} end")
                self.assertEqual(result.text, "token <TOKEN_1> end")
                self.assertEqual(result.counts["token"], 1)
                self.assertNotIn(token, result.text)

    def test_fine_grained_and_refresh_tokens_with_stable_numbering(self):
        result = scrub_text(f"a {GH_PAT} b {GH_REFRESH} c {GH_PAT}")
        self.assertEqual(result.text, "a <TOKEN_1> b <TOKEN_2> c <TOKEN_1>")
        self.assertEqual(result.counts["token"], 3)

    def test_github_token_lengths_are_enforced(self):
        invalid = [
            "ghp_" + GH_BODY[:-1],  # 35
            "ghp_" + GH_BODY + "X",  # 37
            "gho_" + "A" * 35,
            "ghu_" + "A" * 37,
            "ghs_" + "A" * 35,
            "ghr_" + "R" * 36,
            "ghr_" + "R" * 75,
            "github_pat_" + "A" * 22 + "_" + "B" * 58,
            "github_pat_" + "A" * 21 + "_" + "B" * 59,
            "github_pat_" + "A" * 22 + "C" + "B" * 59,
        ]
        text = "\n".join(invalid)
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["token"], 0)


class ApiKeyTests(unittest.TestCase):
    def test_sk_api_keys_redacted_and_numbered(self):
        text = f"openai {SK} proj {SK_PROJ} anth {SK_ANT} again {SK}"
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "openai <TOKEN_1> proj <TOKEN_2> anth <TOKEN_3> again <TOKEN_1>",
        )
        self.assertEqual(result.counts["token"], 4)
        for secret in (SK, SK_PROJ, SK_ANT):
            self.assertNotIn(secret, result.text)

    def test_short_or_embedded_sk_strings_untouched(self):
        text = "sk-short sk-1234567890abcdefghi task-management-system-very-long-identifier"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["token"], 0)


class JwtTests(unittest.TestCase):
    def test_jwt_redacted_and_stable(self):
        result = scrub_text(f"jwt={JWT}; again {JWT}.")
        self.assertEqual(result.text, "jwt=<TOKEN_1>; again <TOKEN_1>.")
        self.assertEqual(result.counts["token"], 2)
        self.assertNotIn(JWT, result.text)

    def test_two_distinct_jwts_get_distinct_numbers(self):
        result = scrub_text(f"{JWT} then {JWT_OTHER}")
        self.assertEqual(result.text, "<TOKEN_1> then <TOKEN_2>")
        self.assertEqual(result.counts["token"], 2)

    def test_unsigned_jwt_and_sentence_period(self):
        result = scrub_text(f"Token was {JWT}.")
        self.assertEqual(result.text, "Token was <TOKEN_1>.")
        result = scrub_text(f"Unsigned {JWT_UNSIGNED}.")
        self.assertEqual(result.text, "Unsigned <TOKEN_1>.")
        self.assertEqual(result.counts["token"], 1)

    def test_jwt_with_padded_signature_segment_is_redacted(self):
        padded = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWZha2U="
        result = scrub_text(f"Token: {padded} ok")
        self.assertEqual(result.text, "Token: <TOKEN_1> ok")
        self.assertEqual(result.counts["token"], 1)

    def test_jwt_shape_does_not_match_versions_hostnames_or_wrong_parts(self):
        text = "\n".join(
            [
                "versions 1.2.3 v1.2.3-rc.1 3.10.13 10.0.0.1",
                "hosts app.example.com a.b.c foo.bar.baz",
                "two-part eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                "four-part eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWZha2U.extrapart",
                "padded-header eyJhbGciOiJIUzI1NiJ9=.eyJzdWIiOiIxIn0=.c2lnbmF0dXJlLWZha2U=",
            ]
        )
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["token"], 0)


class BearerTests(unittest.TestCase):
    def test_bearer_scheme_kept_and_token_replaced(self):
        text = (
            "Authorization: Bearer abcdefghijklmnop1234\n"
            "proxy-authorization: bearer ZYXWVUTSRQPONMLKJIHG9876543210\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "Authorization: Bearer <TOKEN_1>\nproxy-authorization: bearer <TOKEN_2>\n",
        )
        self.assertEqual(result.counts["token"], 2)

    def test_bearer_requires_a_token_like_credential(self):
        text = "Bearer token\nBearer authentication is required\nBearer <your-token>\n"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["token"], 0)

    def test_bearer_and_bare_credentials_share_token_numbering(self):
        text = (
            f"Authorization: Bearer {JWT}\n"
            f"log jwt {JWT}\n"
            f"key {SK}\n"
            f"Authorization: Bearer {SK}\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "Authorization: Bearer <TOKEN_1>\n"
            "log jwt <TOKEN_1>\n"
            "key <TOKEN_2>\n"
            "Authorization: Bearer <TOKEN_2>\n",
        )
        self.assertEqual(result.counts["token"], 4)


class UrlSecretTests(unittest.TestCase):
    SECRET_NAMES = [
        "key",
        "token",
        "secret",
        "signature",
        "sig",
        "password",
        "auth",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "client_secret",
        "passwd",
        "pwd",
        "sessionid",
        "session_id",
        "authorization",
        "credential",
        "credentials",
        "apiKey",
        "accessToken",
        "X-Amz-Signature",
        "X-Amz-Credential",
        "X-Amz-Security-Token",
    ]

    def test_query_secret_parameter_names(self):
        for name in self.SECRET_NAMES:
            with self.subTest(name=name):
                text = f"https://api.example.test/v1/items?{name}=S3cr3tValue&page=2"
                result = scrub_text(text)
                self.assertEqual(
                    result.text,
                    f"https://api.example.test/v1/items?{name}=<URL_SECRET_1>&page=2",
                )
                self.assertEqual(result.counts["url_secret"], 1)
                self.assertNotIn("S3cr3tValue", result.text)

    def test_non_secret_query_parameters_untouched(self):
        text = "https://example.test/search?keyword=hello&monkey=banana&sort=desc&page=2#section"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["url_secret"], 0)

    def test_url_secret_numbering_same_value_and_delimiters(self):
        text = (
            "GET https://api.example.test/cb?token=tok-AAA&state=xyz&sig=tok-AAA"
            "&password=pw-BBB&next=https%3A%2F%2Fa.test%2F#frag HTTP/1.1"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "GET https://api.example.test/cb?token=<URL_SECRET_1>&state=xyz"
            "&sig=<URL_SECRET_1>&password=<URL_SECRET_2>"
            "&next=https%3A%2F%2Fa.test%2F#frag HTTP/1.1",
        )
        self.assertEqual(result.counts["url_secret"], 3)

    def test_url_secret_stops_at_quotes_brackets_and_fragment(self):
        text = (
            '{"url": "https://h.test/v1?secret=topsecret&ok=1"}\n'
            "(https://h.test/cb?token=abc123#frag)\n"
            "'https://h.test/?auth=authval'\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            '{"url": "https://h.test/v1?secret=<URL_SECRET_1>&ok=1"}\n'
            "(https://h.test/cb?token=<URL_SECRET_2>#frag)\n"
            "'https://h.test/?auth=<URL_SECRET_3>'\n",
        )
        self.assertEqual(result.counts["url_secret"], 3)


class UrlCredentialsTests(unittest.TestCase):
    def test_url_userinfo_is_replaced_with_credentials_placeholder(self):
        text = (
            "postgres://admin:s3cr3t@db.example.test:5432/app "
            "https://alice:pw123@web.example.test/login?next=1\n"
            "again postgres://admin:s3cr3t@db.example.test:5432/app"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "postgres://<CREDENTIALS_1>db.example.test:5432/app "
            "https://<CREDENTIALS_2>web.example.test/login?next=1\n"
            "again postgres://<CREDENTIALS_1>db.example.test:5432/app",
        )
        self.assertEqual(result.counts["credentials"], 3)
        self.assertNotIn("admin", result.text)
        self.assertNotIn("s3cr3t", result.text)
        self.assertNotIn("hunter", result.text)
        self.assertNotIn("pw123", result.text)

    def test_credentials_and_query_secret_in_one_url(self):
        result = scrub_text(
            "https://svc:hunter2@api.example.test/cb?token=abc123&user=alice"
        )
        self.assertEqual(
            result.text,
            "https://<CREDENTIALS_1>api.example.test/cb?token=<URL_SECRET_1>&user=alice",
        )
        self.assertEqual(result.counts["credentials"], 1)
        self.assertEqual(result.counts["url_secret"], 1)

    def test_host_port_is_not_mistaken_for_credentials(self):
        text = "https://example.test:8443/path?email=alice@example.com"
        result = scrub_text(text)
        self.assertEqual(result.text, "https://example.test:8443/path?email=<EMAIL_1>")
        self.assertEqual(result.counts["credentials"], 0)
        self.assertEqual(result.counts["email"], 1)


class PemPrivateKeyTests(unittest.TestCase):
    def test_complete_pem_block_multiline_stable_numbering(self):
        block = make_pem("RSA PRIVATE KEY")
        text = f"2026-12-26 ERROR config:\n{block}\n2026-12-26 INFO next line\nkey2:\n{block}\n"
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "2026-12-26 ERROR config:\n<PRIVATE_KEY_1>\n"
            "2026-12-26 INFO next line\nkey2:\n<PRIVATE_KEY_1>\n",
        )
        self.assertEqual(result.counts["private_key"], 2)
        self.assertNotIn("MIIFakeKeyMaterial", result.text)

    def test_pem_variants(self):
        labels = (
            "PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "DSA PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        )
        for label in labels:
            with self.subTest(label=label):
                block = make_pem(label, PEM_BODY_OTHER)
                result = scrub_text(f"before\n{block}\nafter")
                self.assertEqual(result.text, "before\n<PRIVATE_KEY_1>\nafter")
                self.assertEqual(result.counts["private_key"], 1)
                self.assertNotIn(PEM_BODY_OTHER, result.text)

    def test_distinct_pem_blocks_get_distinct_numbers(self):
        text = (
            make_pem("PRIVATE KEY", PEM_BODY)
            + "\n"
            + make_pem("EC PRIVATE KEY", PEM_BODY_OTHER)
        )
        result = scrub_text(text)
        self.assertEqual(result.text, "<PRIVATE_KEY_1>\n<PRIVATE_KEY_2>")
        self.assertEqual(result.counts["private_key"], 2)

    def test_unterminated_pem_block_is_scrubbed_up_to_next_log_line(self):
        text = (
            "2026 ERROR tls dump:\n"
            "-----BEGIN EC PRIVATE KEY-----\n"
            "MHcCAQEEIFakeKeyMaterialForTests0000000000000000000000000000\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "2026 INFO recovered ok\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "2026 ERROR tls dump:\n<PRIVATE_KEY_1>\n2026 INFO recovered ok\n",
        )
        self.assertEqual(result.counts["private_key"], 1)
        self.assertNotIn("MHcCAQEEI", result.text)
        self.assertNotIn("Proc-Type", result.text)

    def test_pem_marker_mention_without_key_material_is_untouched(self):
        text = "Never paste -----BEGIN PRIVATE KEY----- into a chat.\nNothing follows here.\n"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["private_key"], 0)


class HomePathTests(unittest.TestCase):
    def test_posix_home_paths(self):
        text = (
            "/home/alice/projects/app/main.py:42: error\n"
            "backup /home/bob/.ssh/id_rsa\n"
            "again /home/alice/projects/app/main.py"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "<HOME_1>projects/app/main.py:42: error\n"
            "backup <HOME_2>.ssh/id_rsa\n"
            "again <HOME_1>projects/app/main.py",
        )
        self.assertEqual(result.counts["home"], 3)
        self.assertNotIn("alice", result.text)
        self.assertNotIn("bob", result.text)

    def test_posix_home_optional_trailing_slash_same_number(self):
        text = "/home/alice/a /home/alice /home/alice/ /home/alice: /home/alice)"
        result = scrub_text(text)
        self.assertEqual(result.text, "<HOME_1>a <HOME_1> <HOME_1> <HOME_1>: <HOME_1>)")
        self.assertEqual(result.counts["home"], 5)

    def test_posix_home_url_routes_and_other_prefixes(self):
        text = (
            "https://example.test/home/alice/profile\n"
            "file:///home/alice/notes.txt\n"
            "PATH=/home/alice/bin:/usr/bin\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            "https://example.test/home/alice/profile\n"
            "file://<HOME_1>notes.txt\n"
            "PATH=<HOME_1>bin:/usr/bin\n",
        )
        self.assertEqual(result.counts["home"], 2)

    def test_windows_home_paths(self):
        text = (
            r"C:\Users\Alice\Desktop\report.txt"
            + "\n"
            + r"copy D:\Users\Bob\AppData\Roaming\app.ini"
            + "\n"
            + r"again C:\Users\Alice\Desktop\report.txt"
            + "\n"
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            r"<HOME_1>Desktop\report.txt"
            + "\n"
            + r"copy <HOME_2>AppData\Roaming\app.ini"
            + "\n"
            + r"again <HOME_1>Desktop\report.txt"
            + "\n",
        )
        self.assertEqual(result.counts["home"], 3)
        self.assertNotIn("Alice", result.text)
        self.assertNotIn("Bob", result.text)

    def test_windows_home_raw_json_double_backslashes_share_number(self):
        text = (
            r"C:\Users\Alice\Desktop\a.txt"
            + "\n"
            + r'{"path": "C:\\Users\\Alice\\AppData\\Local\\Temp\\log.txt"}'
        )
        result = scrub_text(text)
        self.assertEqual(
            result.text,
            r"<HOME_1>Desktop\a.txt"
            + "\n"
            + r'{"path": "<HOME_1>AppData\\Local\\Temp\\log.txt"}',
        )
        self.assertEqual(result.counts["home"], 2)
        self.assertNotIn("Alice", result.text)

    def test_windows_home_spaced_username_and_bare_path(self):
        text = r"C:\Users\John Smith\Documents\budget.xlsx" + "\n" + r"C:\Users\Alice"
        result = scrub_text(text)
        self.assertEqual(result.text, "<HOME_1>Documents\\budget.xlsx\n<HOME_2>")
        self.assertEqual(result.counts["home"], 2)
        self.assertNotIn("John", result.text)
        self.assertNotIn("Smith", result.text)

    def test_windows_home_requires_drive_boundary_and_name(self):
        text = r"notC:\Users\Alice\x and C:\Users\ still"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["home"], 0)


class IpTests(unittest.TestCase):
    def test_ipv4_is_off_by_default(self):
        text = "client 192.168.1.25:8080 build 1.2.3.4 release v2.0.0.1\n"
        result = scrub_text(text)
        self.assertEqual(result.text, text)
        self.assertEqual(result.counts["ip"], 0)

    def test_redact_ip_opt_in_validates_octets_and_boundaries(self):
        text = (
            "client 192.168.1.25:8080 and 192.168.1.25 repeated; v1.2.3.4 stays; "
            "999.1.2.3 and 10.0.0.256 and 1.2.3 stay; end 10.0.0.1. cidr 10.0.0.0/8"
        )
        result = scrub_text(text, redact_ip=True)
        self.assertEqual(
            result.text,
            "client <IP_1>:8080 and <IP_1> repeated; v1.2.3.4 stays; "
            "999.1.2.3 and 10.0.0.256 and 1.2.3 stay; end <IP_2>. cidr <IP_3>/8",
        )
        self.assertEqual(result.counts["ip"], 4)
        self.assertNotIn("192.168.1.25", result.text)
        self.assertNotIn("10.0.0.1", result.text)

    def test_redact_ip_requires_explicit_opt_in_with_rules(self):
        text = "ip 203.0.113.77 mail alice@example.com"
        self.assertEqual(
            scrub_text(text, rules="pii").text, "ip 203.0.113.77 mail <EMAIL_1>"
        )
        self.assertEqual(
            scrub_text(text, rules="pii", redact_ip=True).text,
            "ip <IP_1> mail <EMAIL_1>",
        )
        self.assertEqual(
            scrub_text(text, rules="secrets", redact_ip=True).text,
            "ip 203.0.113.77 mail alice@example.com",
        )
        self.assertEqual(
            scrub_text(text, rules="all", redact_ip=True).text,
            "ip <IP_1> mail <EMAIL_1>",
        )


class GeneralBehaviourTests(unittest.TestCase):
    def test_stable_numbering_is_per_category_in_first_appearance_order(self):
        text = (
            "b@example.org 13900001111 8.8.8.8 a@example.org b@example.org "
            "13900001111 1.1.1.1 8.8.8.8"
        )
        result = scrub_text(text, redact_ip=True)
        self.assertEqual(
            result.text,
            "<EMAIL_1> <PHONE_1> <IP_1> <EMAIL_2> <EMAIL_1> <PHONE_1> <IP_2> <IP_1>",
        )
        self.assertEqual(result.counts["email"], 3)
        self.assertEqual(result.counts["phone"], 2)
        self.assertEqual(result.counts["ip"], 3)

    def test_rules_selection_secrets_and_pii(self):
        text = f"mail alice@example.com token {GH_CLASSIC} phone 13812345678"
        secrets = scrub_text(text, rules="secrets")
        self.assertEqual(
            secrets.text, f"mail alice@example.com token <TOKEN_1> phone 13812345678"
        )
        self.assertEqual(secrets.counts["token"], 1)
        self.assertEqual(secrets.counts["email"], 0)
        self.assertEqual(secrets.counts["phone"], 0)

        pii = scrub_text(text, rules="pii")
        self.assertEqual(pii.text, f"mail <EMAIL_1> token {GH_CLASSIC} phone <PHONE_1>")
        self.assertEqual(pii.counts["email"], 1)
        self.assertEqual(pii.counts["phone"], 1)
        self.assertEqual(pii.counts["token"], 0)

        everything = scrub_text(text, rules="all")
        self.assertEqual(
            everything.text, "mail <EMAIL_1> token <TOKEN_1> phone <PHONE_1>"
        )
        self.assertEqual(everything.total, 3)

    def test_invalid_rules_and_types_raise(self):
        with self.assertRaises(ValueError):
            scrub_text("x", rules="everything")
        with self.assertRaises(TypeError):
            scrub_text(b"bytes are not text")  # type: ignore[arg-type]

    def test_crlf_and_surrounding_whitespace_preserved(self):
        text = "2026 INFO a@example.com\r\nnext 13812345678\r\n\ttabbed end"
        result = scrub_text(text)
        self.assertEqual(
            result.text, "2026 INFO <EMAIL_1>\r\nnext <PHONE_1>\r\n\ttabbed end"
        )
        self.assertEqual(result.counts["email"], 1)
        self.assertEqual(result.counts["phone"], 1)

    def test_placeholders_are_not_rematched_on_a_second_pass(self):
        text = (
            f"mail alice@example.com token {GH_CLASSIC} phone 13812345678 "
            "https://u:pw@h.test/x?token=abc&page=1 /home/alice/app "
            + r"C:\Users\Alice\Desktop\a.txt"
            + " ip 203.0.113.5\n"
            + make_pem("RSA PRIVATE KEY")
            + "\n"
        )
        first = scrub_text(text, redact_ip=True)
        self.assertEqual(first.total, 9)
        second = scrub_text(first.text, redact_ip=True)
        self.assertEqual(second.text, first.text)
        self.assertEqual(second.total, 0)
        self.assertEqual(second.counts, zero_counts())

    def test_counts_schema_summary_and_no_original_retained(self):
        original = "a@example.com a@example.com"
        result = scrub_text(original)
        self.assertEqual(result.text, "<EMAIL_1> <EMAIL_1>")
        self.assertEqual(tuple(result.counts.keys()), CATEGORIES)
        self.assertEqual(set(result.counts), set(CATEGORIES))
        self.assertEqual(set(PLACEHOLDERS), set(CATEGORIES))
        self.assertEqual(result.counts["email"], 2)
        self.assertEqual(result.total, 2)
        self.assertTrue(result.found)
        summary = result.summary()
        self.assertEqual(list(summary.keys()), ["counts"])
        self.assertEqual(summary["counts"], result.counts)
        self.assertEqual(summary["counts"]["email"], 2)
        self.assertEqual(sum(summary["counts"].values()), 2)
        # Neither the result object, its repr, nor the JSON summary keeps
        # the original value.
        serialised = json.dumps(summary, sort_keys=True)
        self.assertNotIn("a@example.com", result.text)
        self.assertNotIn("a@example.com", repr(result))
        self.assertNotIn("a@example.com", serialised)
        self.assertEqual(set(RULESETS), {"all", "secrets", "pii"})


# ---------------------------------------------------------------------------
# CLI: python -m logscrub
# ---------------------------------------------------------------------------


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="logscrub-test-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args, stdin: bytes | None = None):
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "logscrub", *[str(arg) for arg in args]],
            input=stdin,
            capture_output=True,
            cwd=str(REPO_ROOT),
            env=env,
            timeout=60,
        )

    def _file(self, name: str, content) -> Path:
        path = self.tmp / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_bytes(content.encode("utf-8"))
        return path

    def _assert_no_leak(self, proc, canaries):
        haystacks = (
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
        for canary in canaries:
            for haystack in haystacks:
                self.assertNotIn(canary, haystack)

    def test_cli_default_prints_scrubbed_body_and_report_without_originals(self):
        original = (
            f"2026 INFO user alice@example.com token {GH_CLASSIC} phone 13812345678\n"
        )
        source = self._file("app.log", original)
        before = source.read_bytes()

        proc = self._run(source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.decode("utf-8"),
            "2026 INFO user <EMAIL_1> token <TOKEN_1> phone <PHONE_1>\n",
        )
        report = proc.stderr.decode("utf-8")
        self.assertIn("3 finding(s)", report)
        for category in ("email", "token", "phone"):
            self.assertIn(f"{category}: 1", report)
        self._assert_no_leak(proc, ["alice@example.com", GH_CLASSIC, "13812345678"])
        # Default mode never edits the input file.
        self.assertEqual(source.read_bytes(), before)

    def test_cli_clean_input_stdout_is_byte_identical(self):
        original = "2026 INFO nothing sensitive: v1.2.3 port 8080\n\ttabbed\n"
        source = self._file("clean.log", original)
        proc = self._run(source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, original.encode("utf-8"))
        self.assertIn("no findings", proc.stderr.decode("utf-8"))
        self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_cli_json_summary_only_contains_counts(self):
        original = f"mail alice@example.com twice alice@example.com token {JWT} ip 203.0.113.9\n"
        source = self._file("app.log", original)
        proc = self._run("--json-summary", source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(list(payload.keys()), ["counts"])
        self.assertEqual(set(payload["counts"]), set(CATEGORIES))
        expected = zero_counts()
        expected["email"] = 2
        expected["token"] = 1
        # --redact-ip was not passed, so the IP address is not counted.
        self.assertEqual(payload["counts"], expected)
        self._assert_no_leak(proc, ["alice@example.com", JWT, "203.0.113.9"])
        # Only the counts JSON is printed: no scrubbed body, no placeholders.
        self.assertNotIn("<EMAIL", proc.stdout.decode("utf-8"))
        self.assertTrue(proc.stdout.decode("utf-8").lstrip().startswith('{"counts"'))

    def test_cli_json_summary_with_output_writes_file_and_json(self):
        original = f"a@example.com {GH_CLASSIC}\n"
        source = self._file("in.log", original)
        out = self.tmp / "out.log"
        proc = self._run("--json-summary", "--output", out, source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(payload["counts"]["email"], 1)
        self.assertEqual(payload["counts"]["token"], 1)
        self.assertEqual(out.read_text(encoding="utf-8"), "<EMAIL_1> <TOKEN_1>\n")
        self._assert_no_leak(proc, ["a@example.com", GH_CLASSIC])
        self.assertNotIn("<EMAIL", proc.stdout.decode("utf-8"))
        self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_cli_check_exit1_on_findings_without_printing_body(self):
        original = f"secret alice@example.com {SK}\n"
        source = self._file("app.log", original)

        proc = self._run("--check", source)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")
        report = proc.stderr.decode("utf-8")
        self.assertIn("2 finding(s)", report)
        self.assertIn("email: 1", report)
        self.assertIn("token: 1", report)
        self._assert_no_leak(proc, ["alice@example.com", SK])
        self.assertFalse((self.tmp / "out.log").exists())

        proc = self._run("--check", "--json-summary", source)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr, b"")
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(payload["counts"]["email"], 1)
        self.assertEqual(payload["counts"]["token"], 1)
        self._assert_no_leak(proc, ["alice@example.com", SK])
        self.assertNotIn("<EMAIL", proc.stdout.decode("utf-8"))
        self.assertNotIn("<TOKEN", proc.stdout.decode("utf-8"))

    def test_cli_check_clean_exit0(self):
        source = self._file("clean.log", "all clear v1.2.3\n")
        proc = self._run("--check", source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("no findings", proc.stderr.decode("utf-8"))

        proc = self._run("--check", "--json-summary", source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, b"")
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(payload, {"counts": zero_counts()})

    def test_cli_check_with_output_is_usage_error(self):
        source = self._file("app.log", "a@example.com\n")
        out = self.tmp / "out.log"
        proc = self._run("--check", "--output", out, source)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("--check", proc.stderr.decode("utf-8"))
        self.assertFalse(out.exists())

    def test_cli_output_file_written_and_report_on_stderr(self):
        original = f"mail alice@example.com token {SK}\n"
        source = self._file("in.log", original)
        out = self._file("out.log", "stale content\n")
        proc = self._run("--output", out, source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(
            out.read_text(encoding="utf-8"), "mail <EMAIL_1> token <TOKEN_1>\n"
        )
        report = proc.stderr.decode("utf-8")
        self.assertIn("email: 1", report)
        self.assertIn("token: 1", report)
        self._assert_no_leak(proc, ["alice@example.com", SK])
        self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_cli_refuses_to_overwrite_input_file(self):
        original = "mail alice@example.com\n"
        source = self._file("in.log", original)
        proc = self._run("--output", source, source)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("refusing", proc.stderr.decode("utf-8"))
        self.assertEqual(source.read_text(encoding="utf-8"), original)
        self.assertEqual(list(self.tmp.glob(".logscrub-*")), [])

    def test_cli_reads_stdin_with_dash_and_as_default(self):
        payload = "email alice@example.com\n".encode("utf-8")
        for args in (("-",), ()):
            with self.subTest(args=args):
                proc = self._run(*args, stdin=payload)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.decode("utf-8"), "email <EMAIL_1>\n")
                self.assertIn("email: 1", proc.stderr.decode("utf-8"))

    def test_cli_redact_ip_flag(self):
        original = f"ip 198.51.100.23 mail alice@example.com token {GH_CLASSIC}\n"
        source = self._file("app.log", original)

        proc = self._run(source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(
            proc.stdout.decode("utf-8"),
            f"ip 198.51.100.23 mail <EMAIL_1> token <TOKEN_1>\n",
        )
        self.assertNotIn("ip: 1", proc.stderr.decode("utf-8"))

        proc = self._run("--redact-ip", "--json-summary", source)
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(payload["counts"]["ip"], 1)
        self.assertEqual(payload["counts"]["email"], 1)
        self.assertEqual(payload["counts"]["token"], 1)

        proc = self._run("--redact-ip", source)
        self.assertEqual(
            proc.stdout.decode("utf-8"),
            "ip <IP_1> mail <EMAIL_1> token <TOKEN_1>\n",
        )
        self.assertIn("ip: 1", proc.stderr.decode("utf-8"))

    def test_cli_rules_flag(self):
        original = f"ip 198.51.100.23 mail alice@example.com token {GH_CLASSIC}\n"
        source = self._file("app.log", original)

        proc = self._run("--rules", "secrets", source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(
            proc.stdout.decode("utf-8"),
            f"ip 198.51.100.23 mail alice@example.com token <TOKEN_1>\n",
        )
        self.assertNotIn("email:", proc.stderr.decode("utf-8"))

        proc = self._run("--rules", "pii", "--redact-ip", source)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(
            proc.stdout.decode("utf-8"),
            f"ip <IP_1> mail <EMAIL_1> token {GH_CLASSIC}\n",
        )
        self.assertNotIn("token:", proc.stderr.decode("utf-8"))

    def test_cli_invalid_flags_exit2(self):
        source = self._file("app.log", "hello\n")
        cases = [
            ("--definitely-not-a-flag",),
            ("--rules", "bogus", source),
            ("--output",),
            ("--json-summary=maybe", source),
        ]
        for args in cases:
            with self.subTest(args=args):
                proc = self._run(*args)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, b"")
                self.assertTrue(proc.stderr)

    def test_cli_missing_input_and_directory_exit2(self):
        proc = self._run(self.tmp / "does-not-exist.log")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("not found", proc.stderr.decode("utf-8"))

        proc = self._run(self.tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("not a regular file", proc.stderr.decode("utf-8"))

    def test_cli_invalid_utf8_exit2_and_no_output_written(self):
        source = self._file("bad.log", b"log \xff\xfe broken\n")
        out = self.tmp / "out.log"
        proc = self._run("--output", out, source)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("UTF-8", proc.stderr.decode("utf-8"))
        self.assertFalse(out.exists())

    def test_cli_unwritable_output_exit2(self):
        source = self._file("app.log", "a@example.com\n")
        out = self.tmp / "missing-dir" / "out.log"
        proc = self._run("--output", out, source)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("cannot write output", proc.stderr.decode("utf-8"))
        self.assertEqual(source.read_text(encoding="utf-8"), "a@example.com\n")

    def test_cli_version(self):
        proc = self._run("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("logscrub 0.1.0", proc.stdout.decode("utf-8"))

    def test_cli_report_never_leaks_any_category_original(self):
        pem_block = make_pem(
            "PRIVATE KEY", "MIIFakeCanaryPrivateKeyMaterial" + "0" * 40
        )
        original = (
            "2026-12-26 ERROR leak drill\n"
            "email alice@example.com phone 13812345678 ip 203.0.113.77\n"
            f"github {GH_CLASSIC}\n"
            f"openai {SK}\n"
            f"jwt {JWT}\n"
            "GET https://api.example.test/cb?token=urlsecretvalue99&page=1\n"
            "db postgres://svc:hunter2pw@db.example.test:5432/app\n"
            + r"home /home/zoe/project and C:\Users\Zoe\Desktop\a.txt"
            + "\n"
            + pem_block
            + "\n"
        )
        source = self._file("drill.log", original)
        canaries = [
            "alice@example.com",
            "13812345678",
            "203.0.113.77",
            GH_CLASSIC,
            SK,
            JWT,
            "urlsecretvalue99",
            "hunter2pw",
            "/home/zoe",
            "Zoe",
            "zoe",
            "FakeCanaryPrivateKeyMaterial",
        ]

        proc = self._run("--redact-ip", source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self._assert_no_leak(proc, canaries)
        body = proc.stdout.decode("utf-8")
        for placeholder in (
            "<PRIVATE_KEY_1>",
            "<TOKEN_1>",
            "<TOKEN_2>",
            "<TOKEN_3>",
            "<URL_SECRET_1>",
            "<CREDENTIALS_1>",
            "<EMAIL_1>",
            "<PHONE_1>",
            "<HOME_1>",
            "<HOME_2>",
            "<IP_1>",
        ):
            self.assertIn(placeholder, body)
        report = proc.stderr.decode("utf-8")
        self.assertIn("11 finding(s)", report)

        proc = self._run("--redact-ip", "--json-summary", source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        self._assert_no_leak(proc, canaries)
        payload = json.loads(proc.stdout.decode("utf-8"))
        expected = {
            "private_key": 1,
            "token": 3,
            "url_secret": 1,
            "credentials": 1,
            "email": 1,
            "phone": 1,
            "home": 2,
            "ip": 1,
        }
        self.assertEqual(payload, {"counts": expected})
        self.assertEqual(sum(payload["counts"].values()), 11)


if __name__ == "__main__":
    unittest.main()
