import unittest

from h1ops.cvss import CvssError, Vector


class TestCvss(unittest.TestCase):
    def test_known_vectors(self):
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "critical"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": (7.5, "high"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "medium"),
            "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N": (3.1, "low"),
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": (0.0, "none"),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": (9.9, "critical"),
        }
        for vector, (score, severity) in cases.items():
            with self.subTest(vector=vector):
                parsed = Vector.parse(vector)
                self.assertAlmostEqual(parsed.base_score(), score, places=1)
                self.assertEqual(parsed.severity(), severity)

    def test_rejects_bad_metric(self):
        with self.assertRaises(CvssError):
            Vector.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:Z/I:N/A:N").base_score()

    def test_rejects_missing_metric(self):
        with self.assertRaises(CvssError):
            Vector.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N")


if __name__ == "__main__":
    unittest.main()
