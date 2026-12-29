"""Request recipes and startup plans remain coupled to actual source heads."""

from copy import deepcopy
from dataclasses import replace
import unittest

from operations_tests.fixtures import bound, frames, inspected, ledger, reports
from replay import connection_warmups
from wire import H2Priority


class OperationPinTests(unittest.TestCase):
    def test_h2_overlap_only_resolves_equivalent_priority_evidence(self):
        for parent, dependency in [(7, "ByWeight"), (0, "Root")]:
            rows = [
                replace(row, h2_priority=H2Priority(182, True, parent))
                if row.protocol == "h2" and row.stream == 11 else row
                for row in frames()
            ]
            value, sections = inspected(rows)
            plan = ledger(rows).with_joints(reports())
            scope = next(
                scope for scope in value["profiles"][0]["scopes"]
                if scope.get("flow", {}).get("Http", {}).get("method") == "CONNECT"
            )
            first = scope["variants"][0]
            priority = dict(weight=182, exclusive=True, dependency="Unresolved", after_opt_out=False)
            first["capture"]["slots"][1]["capture"]["h2_priority"] = {"Signaled": priority}
            other = deepcopy(first)
            other["id"] = [99] * 32
            observed = other["capture"]["slots"][1]["capture"]["h2_priority"]["Signaled"]
            observed["dependency"] = dependency
            scope["variants"].append(other)

            def chosen():
                return next(op.request for op in plan.with_requests(value, rows, sections).operations if op.name == "ws")

            self.assertEqual(chosen(), bytes(other["id"]).hex())
            scope["variants"].reverse()
            self.assertEqual(chosen(), bytes(other["id"]).hex())
            observed["after_opt_out"] = True
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                chosen()
            observed["dependency"] = "Root" if parent else "ByWeight"
            self.assertEqual(chosen(), bytes(first["id"]).hex())
            priority["weight"] = 181
            with self.assertRaisesRegex(ValueError, "missing"):
                chosen()

    def test_missing_raw_section_or_changed_huffman_flags_cannot_select_request(self):
        rows = frames()
        value, sections = inspected(rows)
        source = ledger(rows).with_joints(reports())
        key = next(iter(sections))
        missing = dict(sections)
        missing.pop(key)
        with self.assertRaisesRegex(ValueError, "raw QPACK"):
            source.with_requests(value, rows, missing)
        section = sections[key]
        sections[key] = replace(
            section,
            fields=(replace(section.fields[0], name_huffman=True),)
            + section.fields[1:],
        )
        with self.assertRaisesRegex(ValueError, "request joint is missing"):
            source.with_requests(value, rows, sections)

    def test_same_fields_in_another_connection_context_do_not_supply_the_pin(self):
        rows = frames()
        value, sections = inspected(rows)
        scope = value["profiles"][0]["scopes"][3]
        scope["context"]["connection"]["resumption"] = "Resumed"
        with self.assertRaisesRegex(ValueError, "request joint is missing"):
            ledger(rows).with_joints(reports()).with_requests(value, rows, sections)

    def test_ambiguous_request_ids_and_malformed_connection_ids_fail_closed(self):
        rows = frames()
        value, sections = inspected(rows)
        scopes = value["profiles"][0]["scopes"]
        other = deepcopy(scopes[3]["variants"][0])
        other["id"] = [99] * 32
        scopes[3]["variants"].append(other)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            ledger(rows).with_joints(reports()).with_requests(value, rows, sections)
        for raw in ([True] * 32, [256] * 32, "x" * 32, [0] * 31):
            value, sections = inspected(rows)
            value["profiles"][0]["scopes"][0]["variants"][0]["id"] = raw
            with self.subTest(raw=raw), self.assertRaisesRegex(
                ValueError, "connection recipe"
            ):
                ledger(rows).with_joints(reports()).with_requests(value, rows, sections)

    def test_initial_operation_must_own_the_bootstrap_reference_and_startup_plan(self):
        rows, planned, value, _sections = bound(bootstrap=True)
        bootstrap = value["profiles"][0]["scopes"][1]["variants"][0]["capture"][
            "slots"
        ][1]["capture"]
        bootstrap["request"] = [0] * 32
        with self.assertRaisesRegex(ValueError, "reference"):
            planned.schedule(value, rows, connection_warmups(value, "h3"))
        rows, planned, value, _sections = bound(bootstrap=True)
        with self.assertRaisesRegex(ValueError, "startup plan"):
            planned.schedule(value, rows, {})
