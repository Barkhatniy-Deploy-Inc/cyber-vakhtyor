import contextlib
import importlib.util
import io
import pathlib
import unittest
from unittest import mock


PATH = pathlib.Path(__file__).resolve().parents[2] / "infrastructure/observability/prober.py"
spec = importlib.util.spec_from_file_location("prober", PATH)
prober = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prober)


class ProberTests(unittest.TestCase):
    def test_success_does_not_read_body_and_closes_connection(self):
        connection = mock.Mock()
        response = connection.getresponse.return_value
        response.status = 200
        with mock.patch.object(prober.http.client, "HTTPConnection", return_value=connection):
            self.assertTrue(prober.probe(5))
        connection.request.assert_called_once_with("GET", "/ready")
        response.read.assert_not_called()
        connection.close.assert_called_once()

    def test_non_success_and_exceptions_are_safe(self):
        for failure in (503, OSError("secret-url-and-body"), TimeoutError("secret-token")):
            with self.subTest(failure=type(failure)):
                connection = mock.Mock()
                if isinstance(failure, int):
                    connection.getresponse.return_value.status = failure
                else:
                    connection.getresponse.side_effect = failure
                output = io.StringIO()
                with mock.patch.object(prober.http.client, "HTTPConnection", return_value=connection), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    self.assertFalse(prober.probe(5))
                self.assertEqual(output.getvalue(), "")
                connection.close.assert_called_once()

    def test_loop_reports_only_fixed_messages_and_continues(self):
        output = io.StringIO()
        with mock.patch.object(prober, "probe", side_effect=[False, True]), mock.patch.object(prober.time, "sleep", side_effect=[None, KeyboardInterrupt]), contextlib.redirect_stdout(output):
            with self.assertRaises(KeyboardInterrupt):
                prober.run(30, 5)
        self.assertEqual(output.getvalue(), "readiness: failure\nreadiness: success\n")

    def test_invalid_configuration_is_rejected_without_echoing_input(self):
        for value in ("secret", "nan", "inf", "0", "-1"):
            with self.subTest(value=value), mock.patch.dict(prober.os.environ, {"PROBER_TIMEOUT_SECONDS": value}):
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    self.assertEqual(prober.main(), 2)
                self.assertEqual(output.getvalue(), "invalid prober configuration\n")


if __name__ == "__main__":
    unittest.main()
