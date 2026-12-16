"""Stage 3 request validation without storage or historical state."""

import json
import unittest

from common import ApiError
from validation import validate


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.release = {"day": 5, "ecosystem": "heron", "package": "app", "version": "2.1"}
        self.requirement = {"package": "libz", "range": {"introduced": "0!1.0", "fixed": "2"}}

    def release_body(self, **fields):
        return json.dumps({**self.release, **fields}).encode()

    def invalid(self, op, raw=b"", query=None):
        with self.assertRaises(ApiError) as caught:
            validate(op, raw, query or {})
        self.assertEqual((caught.exception.status, caught.exception.code), (422, "validation_failed"))

    def test_release_preserves_omission_empty_list_and_version_spellings(self):
        for fields in ({}, {"requires": []}, {"requires": [self.requirement]}):
            with self.subTest(fields=fields):
                self.assertEqual(validate("releases", self.release_body(**fields), {}),
                                 ({**self.release, **fields}, {}))
        maximum = [{**self.requirement, "package": f"lib{i}"} for i in range(10)]
        self.assertEqual(validate("releases", self.release_body(requires=maximum), {})[0]["requires"],
                         maximum)
        self.invalid("releases", self.release_body(requires=maximum + [self.requirement]))
        self.invalid("yanks", self.release_body(requires=[]))

    def test_requirements_reject_invalid_shapes_names_and_bounds(self):
        range_cases = (
            {"introduced": "2", "fixed": "0!2.0"},
            {"introduced": None, "fixed": "2.0-prerelease"},
            {"introduced": True, "fixed": None},
            {"introduced": None},
            {"introduced": None, "fixed": None, "extra": 1},
            [],
        )
        bad_requirements = (
            None,
            [self.requirement, self.requirement],
            [{**self.requirement, "package": "app"}],
            [{**self.requirement, "package": "Libz"}],
            [{**self.requirement, "ecosystem": "heron"}],
            [{**self.requirement, "range": None}],
            [None],
            *([{**self.requirement, "range": bounds}] for bounds in range_cases),
        )
        for requirements in bad_requirements:
            with self.subTest(requirements=requirements):
                self.invalid("releases", self.release_body(requires=requirements))

    def test_as_of_is_an_exact_nonnegative_integer_on_historical_routes(self):
        day = 10 ** 50 + 123
        for op in ("deployment", "exposures", "summary"):
            defaults = {"limit": 100} if op == "exposures" else {}
            self.assertEqual(validate(op, b"", {}), ({}, defaults))
            self.assertEqual(validate(op, b"", {"as_of": [str(day)]}),
                             ({}, {**defaults, "as_of": day}))
            for values in ([""], ["-1"], ["1.0"], ["1e3"], [" 2"], ["1", "2"]):
                with self.subTest(op=op, values=values):
                    self.invalid(op, query={"as_of": values})
        self.invalid("advisory", query={"as_of": ["0"]})
        self.invalid("releases", self.release_body(), {"as_of": ["0"]})
        self.assertEqual(
            validate("exposures", b"", {
                "as_of": ["0"], "limit": ["5"], "after": ["d/A"], "ecosystem": ["heron"],
            }),
            ({}, {"as_of": 0, "limit": 5, "after": ("d", "A"), "ecosystem": "heron"}),
        )
        self.invalid("exposures", query={"as_of": ["0"], "limit": ["501"]})
        self.invalid("exposures", query={"as_of": ["0"], "after": ["d"]})


if __name__ == "__main__":
    unittest.main()
