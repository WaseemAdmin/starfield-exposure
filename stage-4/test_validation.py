"""Request validation without storage or historical state."""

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

    def invalid(self, op, raw=b"", query=None, **context):
        with self.assertRaises(ApiError) as caught:
            validate(op, raw, query or {}, **context)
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

    def test_amendment_ranges_use_the_advisory_ecosystem(self):
        body = {"day": 12, "ranges": [{"introduced": "1", "fixed": "1.0"}], "severity": 85}
        raw = json.dumps(body).encode()
        self.assertEqual(validate("amendments", raw, {}, ecosystem="crane"), (body, {}))
        self.invalid("amendments", raw, ecosystem="heron")
        self.invalid("amendments", raw, ecosystem="plain")
        self.assertEqual(validate("amendments", raw, {}), (body, {}))

        heron = {"introduced": "1!2", "fixed": None}
        crane = {"introduced": "1:2", "fixed": None}
        for bounds in (heron, crane):
            payload = {"day": 12, "ranges": [bounds]}
            self.assertEqual(validate("amendments", json.dumps(payload).encode(), {}), (payload, {}))
        self.invalid("amendments", json.dumps({"day": 12, "ranges": [heron, crane]}).encode())

    def test_amendment_withdrawal_and_exploit_use_strict_fields(self):
        self.assertEqual(validate("amendments", b'{"day":12,"severity":0}', {}),
                         ({"day": 12, "severity": 0}, {}))
        for raw in (
            b'{"day":12}', b'{"day":12,"severity":true}', b'{"day":12,"severity":101}',
            b'{"day":12,"severity":0,"ecosystem":"plain"}', b'{"day":12,"ranges":[]}',
            b'{"day":12,"ranges":null}', b'{"day":12,"ranges":[{"fixed":null}]}',
            b'{"day":12,"ranges":[{"introduced":null,"fixed":null,"more":0}]}',
        ):
            with self.subTest(raw=raw):
                self.invalid("amendments", raw, ecosystem="plain")
        self.assertEqual(validate("withdrawal", b'{"day":12}', {}), ({"day": 12}, {}))
        self.invalid("withdrawal", b'{"day":12,"severity":1}')
        self.assertEqual(validate("exploited", b'{"day":12}', {}), ({"day": 12}, {}))
        for since in (0, 12):
            payload = {"day": 12, "since": since}
            self.assertEqual(validate("exploited", json.dumps(payload).encode(), {}), (payload, {}))
        for since in (-1, 13, True, 1.0, "1", None):
            self.invalid("exploited", json.dumps({"day": 12, "since": since}).encode())

    def test_acceptance_requires_valid_ids_and_an_inclusive_end_day(self):
        day = 10 ** 50 + 1
        payload = {"deployment_id": "d:1", "advisory_id": "A.1", "until": day, "day": day}
        self.assertEqual(validate("acceptances", json.dumps(payload).encode(), {}), (payload, {}))
        for fields in (
            {"until": day - 1}, {"until": True}, {"until": "20"}, {"until": 2.0},
            {"advisory_id": ""}, {"deployment_id": "/"}, {"from": day},
        ):
            with self.subTest(fields=fields):
                self.invalid("acceptances", json.dumps({**payload, **fields}).encode())

    def test_known_needs_as_of_and_is_available_only_on_fleet_reads(self):
        day = 10 ** 50 + 1
        for op in ("summary", "exposures"):
            defaults = {"limit": 100} if op == "exposures" else {}
            query = {"known": [str(day)], "as_of": [str(day)]}
            self.assertEqual(validate(op, b"", query),
                             ({}, {**defaults, "known": day, "as_of": day}))
            for known in ([""], ["-1"], ["1.0"], ["1e3"], ["1", "2"], ["9"]):
                self.invalid(op, query={"known": known, "as_of": ["10"]})
            self.invalid(op, query={"known": ["10"]})
            self.invalid(op, query={"known": ["10"], "as_of": [""]})
        self.invalid("deployment", query={"known": ["10"], "as_of": ["9"]})


if __name__ == "__main__":
    unittest.main()
