import unittest
import uuid
import json
import signal
import subprocess
from unittest.mock import patch

import resource_test


class LimitsTest(unittest.TestCase):
    def test_rejects_missing_or_weakened_limits(self):
        good = {"Memory": 33554432, "MemorySwap": 33554432,
                "NanoCpus": 250000000, "PidsLimit": 32}
        resource_test.check_limits(good)
        for key in good:
            bad = dict(good, **{key: 0})
            with self.subTest(key=key), self.assertRaises(ValueError):
                resource_test.check_limits(bad)

    def test_never_starts_when_inspection_fails(self):
        def docker(*args):
            if args[0] == "create":
                return "owned-id"
            if args[0] == "inspect":
                if args[1] == "owned-id":
                    return "[{}]"
                return json.dumps([{"Id": "owned-id", "Config": {"Labels": {"resource-test.owner": "token"}}}])
            return ""
        with patch.object(uuid, "uuid4") as uid, patch.object(resource_test, "docker", side_effect=docker) as run:
            uid.return_value.hex = "token"
            with self.assertRaises((ValueError, KeyError)):
                resource_test.main()
        calls = [call.args for call in run.call_args_list]
        self.assertNotIn(("start", "owned-id"), calls)
        self.assertIn(("rm", "-f", "owned-id"), calls)

    def test_timeout_removes_only_verified_container(self):
        def docker(*args):
            if args[0] == "create":
                raise subprocess.TimeoutExpired(args, 45)
            if args[0] == "inspect":
                return json.dumps([{"Id": "owned-id", "Config": {"Labels": {"resource-test.owner": "token"}}}])
            return ""
        with patch.object(uuid, "uuid4") as uid, patch.object(resource_test, "docker", side_effect=docker) as run:
            uid.return_value.hex = "token"
            with self.assertRaises(subprocess.TimeoutExpired):
                resource_test.main()
        self.assertIn(("rm", "-f", "owned-id"), [c.args for c in run.call_args_list])

    def test_foreign_label_is_never_removed(self):
        def docker(*args):
            if args[0] == "create":
                raise subprocess.TimeoutExpired(args, 45)
            return json.dumps([{"Id": "foreign-id", "Config": {"Labels": {"resource-test.owner": "other"}}}])
        with patch.object(uuid, "uuid4") as uid, patch.object(resource_test, "docker", side_effect=docker) as run:
            uid.return_value.hex = "token"
            with self.assertRaises(subprocess.TimeoutExpired):
                resource_test.main()
        self.assertFalse(any(c.args[0] == "rm" for c in run.call_args_list))

    def test_sigterm_during_create_runs_cleanup(self):
        def docker(*args):
            if args[0] == "create":
                signal.raise_signal(signal.SIGTERM)
            if args[0] == "inspect":
                return json.dumps([{"Id": "owned-id", "Config": {"Labels": {"resource-test.owner": "token"}}}])
            return ""
        previous = signal.getsignal(signal.SIGTERM)
        with patch.object(uuid, "uuid4") as uid, patch.object(resource_test, "docker", side_effect=docker) as run:
            uid.return_value.hex = "token"
            with self.assertRaises(SystemExit):
                resource_test.main()
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)
        self.assertIn(("rm", "-f", "owned-id"), [c.args for c in run.call_args_list])


if __name__ == "__main__":
    unittest.main()
