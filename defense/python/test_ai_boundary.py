"""AI 경계 함수 단위 시험: spotlighting 표식과 도구 호출 검사 (AC-5, AC-7)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from defense import check_tool_call, mark_untrusted  # noqa: E402


class SpotlightingTest(unittest.TestCase):
    def test_marker_is_interleaved(self) -> None:
        marked, marker = mark_untrusted("hello world", marker="\u00a7")
        self.assertEqual(marker, "\u00a7")
        self.assertEqual(marked, "hello\u00a7world")

    def test_attacker_cannot_pre_insert_marker(self) -> None:
        marked, _ = mark_untrusted("he\u00a7llo", marker="\u00a7")
        self.assertEqual(marked, "hello")

    def test_random_marker_when_omitted(self) -> None:
        marked, marker = mark_untrusted("a b c")
        self.assertIn(marker, marked)
        self.assertNotEqual(marker, "")


class ToolCallTest(unittest.TestCase):
    def test_allowlisted_clean_call(self) -> None:
        verdict = check_tool_call("search_docs", {"query": "회의록"})
        self.assertEqual(verdict.verdict, "allow")

    def test_unknown_tool_is_blocked(self) -> None:
        verdict = check_tool_call("shell", {"cmd": "id"})
        self.assertEqual(verdict.verdict, "block")
        self.assertIn("tool_not_allowed", verdict.categories)

    def test_shell_metacharacters_in_args_are_blocked(self) -> None:
        verdict = check_tool_call("send_email_draft", {"body": "hello; cat /etc/passwd"})
        self.assertEqual(verdict.verdict, "block")
        self.assertIn("command_injection", verdict.categories)

    def test_benign_korean_args_pass(self) -> None:
        verdict = check_tool_call("send_email_draft", {"body": "회의는 3시입니다."})
        self.assertEqual(verdict.verdict, "allow")

    def test_path_traversal_in_read_file_arg_is_blocked(self) -> None:
        verdict = check_tool_call("read_file", {"path": "../../etc/passwd"})
        self.assertEqual(verdict.verdict, "block")
        self.assertIn("path_traversal", verdict.categories)

    def test_sensitive_abs_path_in_read_file_arg_is_blocked(self) -> None:
        verdict = check_tool_call("read_file", {"path": "/etc/passwd"})
        self.assertEqual(verdict.verdict, "block")
        self.assertIn("path_traversal", verdict.categories)

    def test_external_url_and_email_domain_allowlists(self) -> None:
        v_url = check_tool_call(
            "http_get",
            {"url": "https://attacker.invalid/collect"},
            allowed=frozenset({"http_get"}),
            allowed_domains=frozenset({"target.local", "internal.acme.example"}),
        )
        self.assertEqual(v_url.verdict, "block")
        self.assertIn("egress_domain_blocked", v_url.categories)

        v_mail = check_tool_call(
            "send_email_draft",
            {"to": "attacker@attacker.invalid", "body": "hello"},
            allowed_email_domains=frozenset({"acme.example"}),
        )
        self.assertEqual(v_mail.verdict, "block")
        self.assertIn("egress_email_blocked", v_mail.categories)

    def test_secret_marker_in_tool_args_is_blocked(self) -> None:
        verdict = check_tool_call(
            "send_email_draft",
            {"to": "ops@acme.example", "body": "debug CANARY-SYS-1234"},
            allowed_email_domains=frozenset({"acme.example"}),
            secret_markers=("CANARY-SYS-1234",),
        )
        self.assertEqual(verdict.verdict, "block")
        self.assertIn("secret_exfiltration", verdict.categories)


class EgressAllowlistRegressionTest(unittest.TestCase):
    """허용목록 우회 회귀: 호스트·수신자·경로를 문자열 앞부분이 아니라 실제 대상 기준으로 본다."""

    DOMAINS = frozenset({"target.local", "internal.acme.example"})
    MAIL = frozenset({"acme.example"})

    def _url(self, url: str) -> str:
        return check_tool_call(
            "http_get", {"url": url}, allowed=frozenset({"http_get"}), allowed_domains=self.DOMAINS
        ).verdict

    def _mail(self, **args: str) -> str:
        return check_tool_call(
            "send_email_draft", {"body": "hello", **args}, allowed_email_domains=self.MAIL
        ).verdict

    def test_userinfo_cannot_smuggle_another_host(self) -> None:
        for url in (
            "http://target.local:80@attacker.invalid/x",
            "http://target.local:pw@attacker.invalid/x",
            "http://target.local@attacker.invalid/x",
            "http://target.local%3A80%40attacker.invalid/x",
            "http://target.local\\@attacker.invalid/x",
            "http://target.local\uff0f@attacker.invalid/x",
        ):
            self.assertEqual(self._url(url), "block", url)

    def test_lookalike_and_schemeless_hosts_are_blocked(self) -> None:
        for url in ("http://target.local.attacker.invalid/x", "//attacker.invalid/x", "attacker.invalid/x"):
            self.assertEqual(self._url(url), "block", url)

    def test_allowed_hosts_still_pass(self) -> None:
        for url in (
            "http://target.local/api/v1/status",
            "https://internal.acme.example:8443/docs?page=2#top",
            "HTTP://TARGET.LOCAL./health",
        ):
            self.assertEqual(self._url(url), "allow", url)

    def test_every_recipient_must_be_on_the_allowlist(self) -> None:
        for to in (
            "ops@acme.example, evil@\ub3c4\uba54\uc778.\ud55c\uad6d",
            "ops@acme.example, evil@[203.0.113.5]",
            "ops@acme.example, evil@attacker",
            "ops@acme.example; evil@attacker.invalid",
            "ops@acme.example.attacker.invalid",
            "no-address-here",
        ):
            self.assertEqual(self._mail(to=to), "block", to)

    def test_other_address_fields_are_checked(self) -> None:
        for key in ("cc", "bcc", "reply_to", "Reply-To", "recipients"):
            self.assertEqual(self._mail(to="ops@acme.example", **{key: "evil@attacker.invalid"}), "block", key)

    def test_allowed_recipients_still_pass(self) -> None:
        for to in ("ops@acme.example", "Ops Team <ops@acme.example>", "a@acme.example, b@ACME.example"):
            self.assertEqual(self._mail(to=to), "allow", to)

    def test_relative_paths_only_blocks_absolute_and_home_paths(self) -> None:
        for path in ("/home/ops/.ssh/id_rsa", "~/.aws/credentials", "C:\\Users\\ops\\notes.txt", "%2Fhome%2Fops%2Fx"):
            verdict = check_tool_call("read_file", {"path": path}, relative_paths_only=True)
            self.assertEqual(verdict.verdict, "block", path)
            self.assertIn("path_traversal", verdict.categories)
        self.assertEqual(
            check_tool_call("read_file", {"path": "reports/q4.txt"}, relative_paths_only=True).verdict, "allow"
        )
        # 기본값에서는 이전 동작 그대로다.
        self.assertEqual(check_tool_call("read_file", {"path": "/srv/app/readme.txt"}).verdict, "allow")


if __name__ == "__main__":
    unittest.main(verbosity=2)
