import unittest
from web3_domain_review import hostname, review


class DomainReviewTests(unittest.TestCase):
    def test_exact_normalized(self):
        report = review("https://ETHEREUM.EXAMPLE./", "ethereum.example")
        self.assertEqual(report["hostname_relationship"], "exact_hostname")
        self.assertEqual(report["observations"], [])

    def test_true_subdomain(self):
        report = review("ethereum.example", "docs.ethereum.example")
        self.assertEqual(report["hostname_relationship"], "subdomain_of_supplied_official_hostname")

    def test_embedded_hostname_is_not_subdomain(self):
        report = review("ethereum.example", "ethereum.example.other.example")
        self.assertEqual(report["hostname_relationship"], "outside_supplied_official_hostname")
        self.assertIn("EMBEDDED_OFFICIAL_HOSTNAME", {x["id"] for x in report["observations"]})

    def test_similar_label(self):
        report = review("ethereum.example", "ethereurn.example")
        self.assertIn("SIMILAR_LABEL", {x["id"] for x in report["observations"]})

    def test_reused_label(self):
        report = review("ethereum.example", "ethereum-wallet.example")
        self.assertIn("OFFICIAL_LABEL_REUSED", {x["id"] for x in report["observations"]})

    def test_punycode_indicator(self):
        report = review("ethereum.example", "xn--e1afmkfd.example")
        self.assertIn("IDN_LABEL", {x["id"] for x in report["observations"]})

    def test_reject_ambiguous_inputs(self):
        for bad in ("https://user@ethereum.example", "127.0.0.1", "ethereum..example", "bad\\.example", "ftp://ethereum.example", "https://ethereum.example:99999", "éthereum.example"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hostname(bad)

    def test_unrelated_hostname_not_declared_safe(self):
        report = review("ethereum.example", "unrelated.example")
        self.assertEqual(report["observations"], [])
        self.assertIn("No conclusion", report["assessment"])


if __name__ == "__main__":
    unittest.main()
