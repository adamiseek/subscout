#!/usr/bin/env python3
"""Tests for subscout — run with: python3 -m unittest test_subscout"""

import unittest

import subscout


class TestValidName(unittest.TestCase):
    def test_accepts_plain_subdomain(self):
        self.assertEqual(subscout.valid_name("www.example.com", "example.com"), "www.example.com")

    def test_lowercases_and_strips(self):
        self.assertEqual(subscout.valid_name("  WWW.Example.COM.", "example.com"), "www.example.com")

    def test_rejects_apex(self):
        self.assertIsNone(subscout.valid_name("example.com", "example.com"))

    def test_rejects_wildcards(self):
        self.assertIsNone(subscout.valid_name("*.example.com", "example.com"))

    def test_rejects_unrelated_domain(self):
        self.assertIsNone(subscout.valid_name("evil.org", "example.com"))

    def test_rejects_malformed(self):
        self.assertIsNone(subscout.valid_name("-bad.example.com", "example.com"))

    def test_rejects_subdomain_prefix_squatting(self):
        self.assertIsNone(subscout.valid_name("notexample.com", "example.com"))


class TestResolve(unittest.TestCase):
    def test_valid_host(self):
        ip = subscout.resolve("example.com")
        self.assertTrue(ip and ":" not in ip)

    def test_invalid_host(self):
        self.assertIsNone(subscout.resolve("this-host-does-not-exist.invalid"))


class TestWildcard(unittest.TestCase):
    def test_wildcard_false_on_non_wildcard_domain(self):
        self.assertFalse(subscout.wildcard_detected("google.com"))


class TestCollect(unittest.TestCase):
    def test_no_sources_gives_empty(self):
        found, counts = subscout.collect("example.com", [], timeout=2)
        self.assertEqual(found, set())
        self.assertEqual(counts, {})


if __name__ == "__main__":
    unittest.main()
