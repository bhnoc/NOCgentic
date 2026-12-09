"""Gate for credential scrubbing on browser-facing text.

QA sweep finding: sanitize_output_text() (the user-facing egress sanitizer)
redacted IPs and zone names but never applied the credential patterns that the
LLM-input sanitize() used, so a key quoted in an agent error message reached the
browser intact.

Second requirement, easy to break: the scrubber must NOT eat file hashes. A naive
"40+ base64-ish chars" rule destroys MD5/SHA-1/SHA-256 IOCs, which are exactly
what a SOC analyst needs to see.
"""

import os
import json
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "agents", "shared"))

from credscrub import scrub_secrets  # noqa: E402

SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


class TestCredentialsRemoved:
    @pytest.mark.parametrize(
        "text,leak",
        [
            ("api_key=SUPERSECRETVALUE123", "SUPERSECRETVALUE123"),
            ("api-key: abcdefghijklmnop", "abcdefghijklmnop"),
            ("password: hunter2", "hunter2"),
            ("PASSWORD=CorrectHorseBattery", "CorrectHorseBattery"),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc", "eyJhbGciOiJIUzI1NiJ9"),
            ("aws_secret_access_key=wJalrXUtnFEMI0K7MDENGbPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
            ("key sk-proj-AbCdEf1234567890GhIjKlMn", "sk-proj-AbCdEf1234567890GhIjKlMn"),
            ("token AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ],
    )
    def test_secret_is_removed(self, text, leak):
        assert leak not in scrub_secrets(text)

    def test_long_base64_token_removed(self):
        token = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbg=="
        assert token.rstrip("=") not in scrub_secrets(f"blob {token}")


class TestHashIOCsSurvive:
    """Destroying IOCs would be a worse defect than the leak it prevents."""

    @pytest.mark.parametrize("h", [SHA256, SHA1, MD5])
    def test_hash_is_preserved(self, h):
        assert h in scrub_secrets(f"file hash {h} seen on host")

    def test_hash_survives_alongside_a_secret(self):
        out = scrub_secrets(f"hash={SHA256} api_key=LEAKMENOT123456")
        assert SHA256 in out
        assert "LEAKMENOT123456" not in out


class TestSafety:
    def test_non_strings_and_empty(self):
        assert scrub_secrets("") == ""
        assert scrub_secrets(None) is None
        assert scrub_secrets(42) == 42

    def test_ordinary_text_untouched(self):
        text = "Port scan from 10.220.40.7 to 45.83.193.150 on TCP/4444"
        assert scrub_secrets(text) == text


class TestUserFacingEgressAppliesIt:
    """The whole point: the browser-facing sanitizer must scrub credentials."""

    def test_orchestrator_output_sanitizer_strips_secrets(self):
        pytest.importorskip("fastapi")
        import importlib.util

        path = os.path.join(
            os.path.dirname(__file__), "..", "..", "agents", "orchestrator", "main.py"
        )
        spec = importlib.util.spec_from_file_location("orch_main", path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            pytest.skip(f"orchestrator deps unavailable: {exc}")

        out = module.sanitize_output_text(
            "query failed: api_key=LEAKEDKEYVALUE99 password: hunter2 host 10.0.1.63"
        )
        assert "LEAKEDKEYVALUE99" not in out
        assert "hunter2" not in out
        assert "10.0.1.63" not in out


class TestTelemetryUsesTheSharedScrubber:
    """Debt sweep: telemetry.py carried its own copy of the secret patterns and
    drifted. credscrub grew provider-prefixed-key and aws_secret rules that the
    copy never got, so AKIA/sk- keys reached the OTLP endpoint and the permanent
    S3 trace archive unredacted. Lock the two paths together."""

    @pytest.mark.parametrize(
        "text,leak",
        [
            ("token AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
            ("key sk-proj-AbCdEf1234567890GhIjKlMn", "sk-proj-AbCdEf1234567890GhIjKlMn"),
            ("aws_secret_access_key=wJalrXUtnFEMI0K7MDENGbPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
            ("password: hunter2", "hunter2"),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc", "eyJhbGciOiJIUzI1NiJ9"),
        ],
    )
    def test_telemetry_redaction_matches_credscrub(self, text, leak):
        import telemetry
        assert leak not in telemetry._redact(text), "telemetry redaction drifted from credscrub"

    def test_telemetry_still_preserves_hash_iocs(self):
        import telemetry
        assert SHA256 in telemetry._redact(f"file {SHA256} seen")

    def test_telemetry_has_no_local_secret_patterns(self):
        """A reintroduced local copy is how this drifted the first time."""
        import inspect

        import telemetry
        src = inspect.getsource(telemetry)
        for name in ("_RE_SECRET_TOKEN", "_RE_PASSWORD", "_RE_API_KEY", "_RE_BEARER"):
            assert name not in src, f"{name} is back in telemetry.py; use credscrub"


class TestJsonShapedSecrets:
    """Athena rows reach the LLM as json.dumps output, so the JSON-quoted form is
    the shape that actually occurs in production -- and it was the one shape not
    covered. `password=x` matched; `"password":"x"` did not.

    This is not hypothetical: both `ftp` and `http` carry a real `password` column
    in this catalog, so a credential the sensor captured off the wire could reach
    an external LLM verbatim (LLM_PROVIDER=gemini in prod).
    """

    @pytest.mark.parametrize("key", [
        "password", "passwd", "pwd", "secret", "api_key", "api-key", "apikey",
        "token", "authorization",
    ])
    def test_json_quoted_secret_is_redacted(self, key):
        payload = '{"id_orig_h":"10.220.31.5","%s":"s3kr3t-value"}' % key
        assert "s3kr3t-value" not in scrub_secrets(payload)

    def test_case_insensitive(self):
        assert "s3kr3t" not in scrub_secrets('{"PassWord":"s3kr3t"}')

    def test_value_containing_a_colon_or_space_is_fully_redacted(self):
        """A bare-word rule stops at whitespace, so a value with a space used to
        leak its tail. Anchoring on the closing quote covers the whole value."""
        out = scrub_secrets('{"password":"two words: and a colon"}')
        for leak in ("two words", "and a colon"):
            assert leak not in out

    def test_output_is_still_parseable_json(self):
        """The redaction must not eat a quote. Invalid JSON is worse than a
        redacted value: the model silently misreads the remaining fields."""
        rows = [{"id_orig_h": "10.220.31.5", "user_": "svc", "password": "p"}]
        out = scrub_secrets(json.dumps(rows))
        assert json.loads(out)[0]["password"] == "[REDACTED]"
        assert json.loads(out)[0]["user_"] == "svc", "a non-secret field was damaged"

    def test_hash_iocs_still_survive_in_json(self):
        """The entire reason this module exists: an MD5/SHA is evidence, not a
        secret, and redacting it destroys the analyst's pivot."""
        payload = '{"md5":"%s","sha256":"%s"}' % (MD5, SHA256)
        out = scrub_secrets(payload)
        assert MD5 in out and SHA256 in out

    def test_a_username_is_not_treated_as_a_secret(self):
        """user_ is identity, not a credential, and the analyst needs it."""
        out = scrub_secrets('{"user_":"alice","password":"x"}')
        assert "alice" in out


# ---------------------------------------------------------------------------
# Gaps found 2026-08-04 by pushing the Manifold policy test vectors through the
# REAL export redactor: these three credential forms reached Manifold AND the
# permanent S3 span archive in the clear, because no pattern matched them.
# ---------------------------------------------------------------------------

class TestExportGapsFound20260804:
    def test_pem_private_key_block_is_removed_entirely(self):
        text = (
            "here is the key\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAx7Wn3kQm2p\n"
            "9s0dFakeKeyMaterialHere1234\n"
            "-----END RSA PRIVATE KEY-----\n"
            "and that was it"
        )
        out = scrub_secrets(text)
        assert "BEGIN RSA PRIVATE KEY" not in out
        assert "MIIEowIBAAKCAQEAx7Wn3kQm2p" not in out
        assert "[REDACTED-PRIVATE-KEY]" in out
        # surrounding prose must survive — this runs on analyst-facing text
        assert "here is the key" in out and "and that was it" in out

    def test_openssh_and_ec_key_headers_also_match(self):
        for kind in ("OPENSSH", "EC", "DSA", ""):
            header = f"-----BEGIN {kind} PRIVATE KEY-----".replace("  ", " ")
            out = scrub_secrets(f"leak: {header} body")
            assert "PRIVATE KEY" not in out, kind

    def test_unterminated_header_still_redacted(self):
        # A truncated paste is still a disclosure that a key was present.
        out = scrub_secrets("-----BEGIN PRIVATE KEY----- MIIEow")
        assert "BEGIN" not in out

    def test_two_keys_do_not_collapse_into_one_match(self):
        # Non-greedy: the text BETWEEN two keys must not be swallowed.
        text = ("-----BEGIN PRIVATE KEY-----\naaa\n-----END PRIVATE KEY-----"
                " KEEP-THIS "
                "-----BEGIN PRIVATE KEY-----\nbbb\n-----END PRIVATE KEY-----")
        out = scrub_secrets(text)
        assert "KEEP-THIS" in out
        assert "aaa" not in out and "bbb" not in out

    def test_google_api_key_is_redacted(self):
        out = scrub_secrets("key AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")
        assert "AIzaSy" not in out

    def test_manifold_oidc_secret_is_redacted(self):
        for line in ("MANIFOLD_OIDC_SECRET=s3cret-value-here",
                     "MANIFOLD_OIDC_ID: abc123",
                     "client_secret = hunter2hunter2",
                     "OIDC_SECRET:zzz"):
            out = scrub_secrets(line)
            assert "s3cret-value-here" not in out
            assert "abc123" not in out
            assert "hunter2hunter2" not in out
            assert "zzz" not in out

    def test_file_hashes_still_survive(self):
        # THE carve-out this module exists for: hashes are the IOCs an analyst
        # needs to see. The new rules must not regress it.
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        out = scrub_secrets(f"hashes {sha256} and {md5}")
        assert sha256 in out and md5 in out

    def test_ordinary_prose_untouched(self):
        text = "The Registration zone had 4.2 GB of egress and no private key material."
        assert scrub_secrets(text) == text


class TestUrlSafeBase64TokensFound20260805:
    """Live screenshot review: query-string auth tokens like Google's
    cup2key=/cup2hreq= and JWT signature segments use URL-safe base64
    (RFC 4648 '-'/'_' instead of '+'/'/'), which _RE_SECRET_TOKEN's charset
    didn't include. Every '-'/'_' split the token into short fragments, so
    none ever reached the 40-char floor and real secrets rendered on screen
    verbatim ("cup2key=10:yasFogI_fTvL5ud6bn7fKbyLWBLnuTSwtlhfJCSql-c").
    """

    def test_url_safe_query_token_is_redacted(self):
        token = "yasFogI_fTvL5ud6bn7fKbyLWBLnuTSwtlhfJCSql-c"
        out = scrub_secrets(f"cup2key=10:{token}&cup2hreq=e3b0c44298fc1c149afbf4c899")
        assert token not in out

    def test_url_safe_token_with_only_underscore_is_redacted(self):
        token = "B3ig0VnBuJX341APNQu_dyL2RL0D42hrMLaIid3le_8"
        out = scrub_secrets(f"cup2key=10:{token}&cup2hreq=")
        assert token not in out

    def test_jwt_signature_segment_is_redacted(self):
        sig = "iUMsiToGzi8WPvmfaNmCkDRCMdv_HDpJ25LqTsomeLongerTailToClearForty"
        out = scrub_secrets(f"/?key=eyJhbGciOiJIUzUxMiJ9.{sig}")
        assert sig not in out

    def test_hyphenated_hostname_is_not_treated_as_a_secret(self):
        """'.' still breaks a run, so a long hyphenated domain must survive —
        this must not regress into eating real hostnames/domains."""
        host = "signin.gentlemens-secrets-club.com"
        assert scrub_secrets(f"queried {host} via 8.8.4.4") == f"queried {host} via 8.8.4.4"

    def test_file_hashes_still_survive_alongside_the_widened_charset(self):
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert sha256 in scrub_secrets(f"file hash {sha256} seen on host")


class TestMoreShapeGapsFound20260805:
    """Follow-up sweep after the URL-safe base64 fix, looking for the same
    failure mode elsewhere: a redaction regex whose shape/charset assumption
    doesn't cover a real variant of the thing it's meant to catch."""

    def test_pgp_private_key_block_is_removed(self):
        """PGP's real export header has " BLOCK" between "KEY" and the
        trailing dashes (-----BEGIN PGP PRIVATE KEY BLOCK-----), which neither
        _RE_PRIVATE_KEY nor its header fallback matched before."""
        text = (
            "here is the key\n"
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "lQOYBFxxxxxFakeKeyMaterial\n"
            "-----END PGP PRIVATE KEY BLOCK-----\n"
            "and that was it"
        )
        out = scrub_secrets(text)
        assert "BEGIN PGP" not in out
        assert "lQOYBFxxxxxFakeKeyMaterial" not in out
        assert "[REDACTED-PRIVATE-KEY]" in out
        assert "here is the key" in out and "and that was it" in out

    def test_pgp_unterminated_header_still_redacted(self):
        out = scrub_secrets("-----BEGIN PGP PRIVATE KEY BLOCK----- lQOYBF")
        assert "BEGIN PGP" not in out

    def test_json_secret_value_with_escaped_quote_is_fully_redacted(self):
        """The value group had no backslash-escape awareness, so it stopped
        at an escaped quote and left the real secret tail (after the actual
        closing quote) sitting in the output right after [REDACTED]."""
        out = scrub_secrets('{"password":"ab\\"cd1234567890secretTail"}')
        assert "cd1234567890secretTail" not in out
        assert out == '{"password":"[REDACTED]"}'

    def test_bearer_token_with_base64_padding_is_fully_redacted(self):
        """Non-JWT bearer tokens (opaque OAuth tokens) use standard base64
        with +, /, = padding, which the bearer charset excluded."""
        out = scrub_secrets("Authorization: Bearer AAAB3NzaC1y+ccKV/==")
        assert "ccKV/==" not in out

    @pytest.mark.parametrize("text,leak", [
        ("key sk-ant-api03-abcdefghijklmnop", "sk-ant-api03-abcdefghijklmnop"),
        ("token github_pat_11ABCDEFG1234567890", "github_pat_11ABCDEFG1234567890"),
        ("slack token xoxa-1234567890-abcdefghij", "xoxa-1234567890-abcdefghij"),
        ("stripe key sk_live_abcdefghijklmnop1234", "sk_live_abcdefghijklmnop1234"),
    ])
    def test_additional_provider_prefixes_are_redacted(self, text, leak):
        assert leak not in scrub_secrets(text)

    def test_lone_unescaped_backslash_before_closing_quote_does_not_leak_the_next_field(self):
        """Classic escaped-backslash-before-quote regex trap, caught during
        adversarial review of the fix above: a malformed/naive-string-concat
        value ending in a single backslash right before what should be the
        closing quote (a password containing a literal '\\' that never went
        through a real JSON encoder) made the GREEDY escape-aware value group
        read that '\\"' as an escaped quote and keep consuming straight into
        the NEXT field's opening quote — swallowing '"token' whole and leaving
        the real secret sitting there completely unquoted and unredacted.
        The lookahead requiring the closing quote be followed by ',' or '}'
        stops the match before it can cross into the next field."""
        text = '{"password":"abc\\","token":"REALSECRETTOKENVALUE1234567890","z":"end"}'
        out = scrub_secrets(text)
        assert "REALSECRETTOKENVALUE1234567890" not in out
        assert '"end"' in out, "the trailing field must survive intact"


class TestCapturedTrafficShapes:
    """Shapes seen in the decrypt feed: an OIDC clientSecret in a PUT body, Authorization and
    Cookie headers inside http.client_headers, Stripe client secrets in query strings."""

    @pytest.mark.parametrize(
        "text,leak",
        [
            ('{"clientId":"abc","clientSecret":"FAKEFAKEFAKEFAKE1234567890abcd"}', "FAKEFAKE"),
            ('{"client_secret":"FAKEFAKEFAKEFAKE1234567890abcd"}', "FAKEFAKE"),
            ('{"access_token":"FAKEFAKEFAKEFAKE1234"}', "FAKEFAKE"),
            ('{"Host":"x.test","Cookie":"sessionid=FAKEFAKE1234; csrf=FAKE"}', "FAKEFAKE"),
            ('{"Authorization":"Basic ZmFrZTpmYWtlZmFrZQ=="}', "ZmFrZ"),
            ('{"X-Api-Key":"FAKEFAKEFAKE1234"}', "FAKEFAKE"),
            ("Authorization: Basic ZmFrZTpmYWtlZmFrZQ==", "ZmFrZ"),
            ("Cookie: sessionid=FAKEFAKEFAKEFAKE1234; csrftoken=FAKEFAKE", "FAKEFAKE"),
            ("/pay?payment_intent_client_secret=pi_FAKE123_secret_FAKEFAKE&redirect_status=ok", "FAKEFAKE"),
            ("/cb?access_token=FAKEFAKEFAKE1234&state=1", "FAKEFAKE"),
        ],
    )
    def test_secret_is_removed(self, text, leak):
        assert leak not in scrub_secrets(text)

    def test_json_stays_valid_and_neighbours_survive(self):
        out = json.loads(scrub_secrets('{"Host":"x.test","Cookie":"a=b","Accept":"*/*"}'))
        assert out == {"Host": "x.test", "Cookie": "[REDACTED]", "Accept": "*/*"}

    def test_ordinary_fields_are_not_touched(self):
        text = '{"id_orig_h":"10.220.40.7","method":"GET","uri":"/index.html","host_key":"abc"}'
        assert scrub_secrets(text) == text


class TestIdentityAndUriCredentials:
    """usernames, URI session/auth params, POST bodies, SNMP communities, NTLM names."""

    @pytest.mark.parametrize(
        "text,leak",
        [
            ('{"username":"alice.smith","method":"POST"}', "alice.smith"),
            ('{"user":"bob","n":"1"}', "bob"),
            ('{"community":"canon_admin","version":"2c"}', "canon_admin"),
            ('{"domain_user":"CORP\\\\\\\\carol"}', "carol"),
            ('{"post_body":"anything at all {\\"x\\":1}","status_code":"200"}', "anything at all"),
            ('{"post_body_reply":"HTTP reply body text","uri":"/"}', "reply body text"),
            ("/page?auth=FAKEAUTH123&q=ok", "FAKEAUTH123"),
            ("/a?sid=FAKESID99&b=1", "FAKESID99"),
            ("/a?jsessionid=FAKEJ99&b=1", "FAKEJ99"),
            ("/a?key=FAKEKEY77&b=1", "FAKEKEY77"),
            ("/login?username=alice.smith&next=/", "alice.smith"),
            ("username=bob&password=Hunter2xyz", "bob"),
        ],
    )
    def test_removed(self, text, leak):
        assert leak not in scrub_secrets(text)

    def test_non_secret_params_and_lookalike_names_survive(self):
        text = "/search?q=zeek&page=2&host_key=abc123&monkey=1"
        assert scrub_secrets(text) == text

    def test_row_json_stays_valid_json(self):
        row = {"username": "alice", "community": "public", "post_body": '{"a":"b"}', "method": "GET"}
        out = json.loads(scrub_secrets(json.dumps(row)))
        assert out == {"username": "[REDACTED]", "community": "[REDACTED]",
                       "post_body": "[REDACTED]", "method": "GET"}


class TestColumnRedaction:
    def test_sensitive_columns_blanked_and_others_untouched(self):
        from credscrub import redact_sensitive_columns

        rows = [
            {"username": "alice", "post_body": "x=1", "community": "public", "id_orig_h": "10.220.40.7"},
            {"username": "-", "post_body": "", "user": "bob", "n": "3"},
        ]
        out = redact_sensitive_columns(rows)
        assert out[0] == {"username": "[REDACTED]", "post_body": "[REDACTED]",
                          "community": "[REDACTED]", "id_orig_h": "10.220.40.7"}
        assert out[1] == {"username": "-", "post_body": "", "user": "[REDACTED]", "n": "3"}
        assert rows[0]["username"] == "alice", "input rows must not be mutated"

    def test_column_names_match_case_insensitively(self):
        from credscrub import redact_sensitive_columns

        assert redact_sensitive_columns([{"Password": "p", "PASSWORD": "q"}])[0] == {
            "Password": "[REDACTED]", "PASSWORD": "[REDACTED]"}
