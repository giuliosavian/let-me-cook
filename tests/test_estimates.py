import unittest

from letmecook import model


class EstimateTests(unittest.TestCase):
    def test_per_month(self):
        self.assertEqual(model.per_month(45, 90), 15.0)
        self.assertEqual(model.per_month(5, 0), 0.0)

    def test_typing(self):
        # 30 reps/month x 8 chars: 240/300 = 0.8 min, 240/200 = 1.2 min
        self.assertEqual(model.typing_minutes(30, 8), (0.8, 1.2))
        self.assertEqual(model.typing_minutes(30, 0), (0.0, 0.0))

    def test_cd(self):
        self.assertEqual(model.cd_minutes(12), (0.4, 1.0))

    def test_downloads(self):
        lo, hi = model.downloads_minutes()
        self.assertAlmostEqual(lo, 2 * 10 / 60)
        self.assertAlmostEqual(hi, 3.0)


if __name__ == "__main__":
    unittest.main()
