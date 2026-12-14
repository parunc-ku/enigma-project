"""Student tests for enigma.py (run: python -m unittest -v test_enigma_student.py)."""

import unittest

from enigma_starter_simplified import ALPHABET, ROTOR_SPECS, Plugboard, Rotor, make_machine


def rotor(name, position="A"):
    wiring, notch = ROTOR_SPECS[name]
    return Rotor(name, wiring, notch, position)


class TestEnigmaStudent(unittest.TestCase):
    def test_01_invalid_plugboard_pairs_raise_value_error(self):
        bad = [("AB", "BC"), ("AA",), ("A",), ("ABC",), ("A1",),
               tuple(a + b for a, b in zip(ALPHABET[:11], ALPHABET[11:22]))]
        for pairs in bad:
            with self.subTest(pairs=pairs):
                with self.assertRaises(ValueError):
                    Plugboard(pairs)
        board = Plugboard(("dc", "ba"))  # valid: normalised, reciprocal
        self.assertEqual(board.pairs, ("AB", "CD"))
        self.assertEqual([board.swap(i) for i in range(5)], [1, 0, 3, 2, 4])

    def test_02_rotor_position_validation(self):
        r = rotor("I")
        r.position = "q"
        self.assertEqual(r.position, "Q")
        for bad in ("?", "AB", "", 5, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    r.position = bad
        self.assertEqual(r.position, "Q")  # failed assignments change nothing

    def test_03_rotor_forward_backward_are_inverses(self):
        for name in ROTOR_SPECS:
            r = rotor(name)
            for pos in ALPHABET:
                r.position = pos
                for x in range(26):
                    self.assertEqual(r.backward(r.forward(x)), x)

    def test_04_double_step_sequence(self):
        m = make_machine(positions="ADU")
        seen = []
        for _ in range(4):
            m.encipher_letter("A")
            seen.append(m.positions)
        self.assertEqual(seen, ["ADV", "AEW", "BFX", "BFY"])

    def test_05_reference_vectors_and_nonletters(self):
        self.assertEqual(make_machine().process_text("AAAAA"), "BDZGO")
        m = make_machine()
        self.assertEqual(m.process_text("hello, world! 123"), "ILBDAAMTAZ")
        self.assertEqual(m.positions, "AAK")  # only the 10 letters stepped
        m2 = make_machine()
        self.assertEqual(m2.process_text("!? 42"), "")
        self.assertEqual(m2.positions, "AAA")

    def test_06_round_trip_with_fresh_machine(self):
        settings = dict(positions="MCK", pairs=("AB", "CD", "EF"))
        cipher = make_machine(**settings).process_text("ATTACK")
        self.assertNotEqual(cipher, "ATTACK")
        self.assertEqual(make_machine(**settings).process_text(cipher), "ATTACK")


if __name__ == "__main__":
    unittest.main()
