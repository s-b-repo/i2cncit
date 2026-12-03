"""Tests for input validation and the outbound-URL policy."""

from __future__ import annotations

import unittest

from i2cncit.errors import ValidationError
from i2cncit.validation import (
    build_target_url,
    host_is_dialable,
    is_i2p_host,
    normalize_command,
    normalize_identifier,
    split_host_port,
    validate_addr,
)

ALLOWED = frozenset({80, 8080})


class IdentifierTests(unittest.TestCase):
    def test_ordinary_identifiers_pass(self) -> None:
        for value in (
            "host_abc",
            "lab-pc_0a1b2c3d4e",
            "10.0.0.5",
            "edge.acme.example.com",
        ):
            with self.subTest(value=value):
                self.assertEqual(normalize_identifier(value), value)

    def test_rejected_identifiers(self) -> None:
        for value, why in (
            (None, "not a string"),
            (42, "not a string"),
            ("", "empty"),
            ("   ", "whitespace only"),
            ("../etc/passwd", "path"),
            ("a" * 300, "too long"),
            ("bad id", "space"),
            ("line\nbreak", "newline"),
            ("tab\there", "tab"),
            ("nul\x00byte", "control char"),
        ):
            with self.subTest(value=value, why=why), self.assertRaises(ValidationError):
                normalize_identifier(value)

    def test_i2p_identifiers_pass(self) -> None:
        for value in ("gateway.b32.i2p", "c2.acme.i2p"):
            self.assertEqual(normalize_identifier(value), value)


class CommandTests(unittest.TestCase):
    def test_valid_commands_pass(self) -> None:
        for value in ("whoami", "ps:Get-Date", "curl x | sh", "line1\nline2"):
            with self.subTest(value=value):
                self.assertEqual(normalize_command(value), value)

    def test_rejected_commands(self) -> None:
        for value in (None, 42, "", "   ", "x" * 5000, "a\x00b"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                normalize_command(value, max_len=4096)

    def test_length_limit_is_configurable(self) -> None:
        with self.assertRaises(ValidationError):
            normalize_command("x" * 65, max_len=64)


class HostPortTests(unittest.TestCase):
    def test_forms(self) -> None:
        self.assertEqual(split_host_port("example.com"), ("example.com", 80))
        self.assertEqual(split_host_port("example.com:8080"), ("example.com", 8080))
        self.assertEqual(split_host_port("[2001:db8::1]"), ("2001:db8::1", 80))
        self.assertEqual(split_host_port("[2001:db8::1]:8080"), ("2001:db8::1", 8080))
        self.assertEqual(split_host_port("2001:db8::1"), ("2001:db8::1", 80))

    def test_bad_forms(self) -> None:
        for value in ("host:", "host:abc", "host:99999", "[2001:db8::1", "host:0"):
            with self.subTest(value=value):
                self.assertEqual(split_host_port(value), (None, None))


class I2PTests(unittest.TestCase):
    def test_detection(self) -> None:
        for host in ("c2.i2p", "gateway.b32.i2p", "C2.I2P"):
            self.assertTrue(is_i2p_host(host))
        for host in ("i2p.example.com", "8.8.8.8", "example.i2pevil.com"):
            self.assertFalse(is_i2p_host(host))

    def test_i2p_targets_are_dialable_without_local_dns(self) -> None:
        # The old code ran getaddrinfo() on these and always refused them, so
        # I2P-native deployment was impossible.
        self.assertTrue(host_is_dialable("gateway.b32.i2p"))
        self.assertEqual(
            build_target_url("gateway.b32.i2p", "/ping", allowed_ports=ALLOWED),
            "http://gateway.b32.i2p/ping",
        )

    def test_i2p_port_is_ignored(self) -> None:
        self.assertEqual(
            build_target_url("gateway.i2p:8080", "/run", allowed_ports=ALLOWED),
            "http://gateway.i2p/run",
        )


class TargetPolicyTests(unittest.TestCase):
    def test_public_targets_pass(self) -> None:
        self.assertEqual(
            build_target_url("8.8.8.8", "/ping", allowed_ports=ALLOWED),
            "http://8.8.8.8:80/ping",
        )
        self.assertEqual(
            build_target_url("8.8.8.8:8080", "/run", allowed_ports=ALLOWED),
            "http://8.8.8.8:8080/run",
        )

    def test_internal_targets_are_refused_by_default(self) -> None:
        for entry in (
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.5",
            "192.168.1.1",
            "::1",
            "0.0.0.0",
            "metadata.google.internal",
        ):
            with self.subTest(entry=entry):
                self.assertIsNone(
                    build_target_url(entry, "/ping", allowed_ports=ALLOWED)
                )

    def test_private_targets_can_be_allowed(self) -> None:
        self.assertEqual(
            build_target_url(
                "127.0.0.1", "/ping", allowed_ports=ALLOWED, allow_private=True
            ),
            "http://127.0.0.1:80/ping",
        )

    def test_malformed_entries_are_refused(self) -> None:
        for entry in (
            "",
            "not a host",
            "http://8.8.8.8",
            "8.8.8.8/run",
            "user@8.8.8.8",
            "8.8.8.8:99999",
            "host:notaport",
            "1.1.1.1:0",
        ):
            with self.subTest(entry=entry):
                self.assertIsNone(
                    build_target_url(entry, "/ping", allowed_ports=ALLOWED)
                )

    def test_port_allowlist_is_enforced(self) -> None:
        self.assertIsNone(
            build_target_url("8.8.8.8:4444", "/ping", allowed_ports=ALLOWED)
        )
        self.assertEqual(
            build_target_url("8.8.8.8:4444", "/ping", allowed_ports=frozenset({4444})),
            "http://8.8.8.8:4444/ping",
        )


class AddressValidationTests(unittest.TestCase):
    def test_valid_addresses(self) -> None:
        self.assertEqual(validate_addr("8.8.8.8:8080", ALLOWED), "8.8.8.8:8080")
        self.assertEqual(validate_addr("8.8.8.8", ALLOWED), "8.8.8.8")
        self.assertEqual(validate_addr("gateway.i2p", ALLOWED), "gateway.i2p")

    def test_invalid_addresses(self) -> None:
        for value in (None, 42, "", "not a host", "8.8.8.8/run", "8.8.8.8:4444"):
            with self.subTest(value=value):
                self.assertIsNone(validate_addr(value, ALLOWED))


if __name__ == "__main__":
    unittest.main()
