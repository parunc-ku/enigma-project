"""Additional student-authored tests for the Enigma Phase 2 project."""
import unittest

from bombe_starter_simplified import BombeSimulator, CandidateChecker, CribMenu


class TestAdditionalBombeCases(unittest.TestCase):
    def test_invalid_crib_alignment_is_rejected(self):
        # A crib longer than the ciphertext has no legal alignment.
        attack = BombeSimulator("ABC", "ABCDE")
        self.assertEqual(attack.alignments(), [])
        with self.assertRaises(ValueError):
            CribMenu("ABC", "ABCDE", 0)

    def test_contradictory_plugboard_guess_is_rejected(self):
        ciphertext = "ICXMSKDITVZQCTWTMBOYI"
        crib = "CRYPTOGRAPHYANDCODING"
        attack = BombeSimulator(ciphertext, crib)
        with self.assertRaises(ValueError):
            attack.propagate(attack.menu(0), ("I", "II", "III"),
                             "ABC", "C", "A")

    def test_wrong_complete_key_does_not_match_crib(self):
        ciphertext = "PBFOFEPATRCLANWUMDYLLECSCMBTU"
        crib = "WETTERVORHERSAGE"
        checker = CandidateChecker(ciphertext, crib, 0)
        result = checker.check(("I", "II", "III"), "AAA", ())
        self.assertFalse(result["matches_crib"])
        self.assertNotEqual(result["recovered_crib"], crib)


if __name__ == "__main__":
    unittest.main()
