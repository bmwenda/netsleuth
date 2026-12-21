import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netsleuth.commands import cli
from netsleuth.reporters.reporter import Reporter


class CliContractTests(unittest.TestCase):
    def run_python(self, code: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", code, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_success_and_error_messages_use_separate_streams(self) -> None:
        result = self.run_python(
            "from netsleuth.utils.console_print import console_error, console_success; "
            "console_success('result'); console_error('problem')"
        )

        self.assertEqual(result.returncode, 0)
        self.assertIn("result", result.stdout)
        self.assertNotIn("problem", result.stdout)
        self.assertIn("problem", result.stderr)

    def test_invalid_capture_exits_two_and_reports_to_stderr(self) -> None:
        result = self.run_python(
            "import sys; from netsleuth.commands.cli import main; "
            "sys.argv = ['netsleuth', *sys.argv[1:]]; main()",
            "pcap",
            "summary",
            "invalid.txt",
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("Use a pcap file", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_capture_path_must_be_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            capture_directory = Path(temp_dir) / "capture.pcap"
            capture_directory.mkdir()

            with patch("netsleuth.commands.cli.console_error") as console_error:
                with self.assertRaises(SystemExit) as raised:
                    cli.validate_file(str(capture_directory))

        self.assertEqual(raised.exception.code, 2)
        console_error.assert_called_once_with(f"Not a file: {capture_directory}")

    def test_tilde_capture_path_is_normalized_before_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            capture_file = Path(temp_dir) / "capture.pcap"
            capture_file.touch()
            args = {
                "<capture.pcap>": "~/capture.pcap",
                "pcap": True,
                "summary": True,
            }

            with (
                patch.dict(os.environ, {"HOME": temp_dir}),
                patch("netsleuth.commands.cli.pcap_summary") as pcap_summary,
            ):
                cli.dispatch(args)

        self.assertEqual(args["<capture.pcap>"], str(capture_file))
        pcap_summary.assert_called_once_with(args)

    def test_output_failure_exits_one_and_reports_to_stderr(self) -> None:
        result = self.run_python(
            "import sys\n"
            "from unittest.mock import patch\n"
            "from netsleuth.commands.cli import main\n"
            "sys.argv = ['netsleuth', 'pcap', 'summary', 'capture.pcap']\n"
            "with patch('netsleuth.commands.cli.dispatch', side_effect=OSError('disk full')):\n"
            "    main()\n"
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("disk full", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_help_and_version_skip_the_banner(self) -> None:
        source = (
            "import sys; from netsleuth.commands.cli import main; "
            "sys.argv = ['netsleuth', *sys.argv[1:]]; main()"
        )

        help_result = self.run_python(source, "--help")
        version_result = self.run_python(source, "--version")

        self.assertEqual(help_result.returncode, 0)
        self.assertIn("Examples:", help_result.stdout)
        self.assertEqual(help_result.stderr, "")
        self.assertEqual(version_result.returncode, 0)
        self.assertIn("Netsleuth 0.1.0", version_result.stdout)
        self.assertEqual(version_result.stderr, "")

    def test_csv_writer_writes_rows_and_propagates_file_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "reports" / "details.csv"
            Reporter(str(output_file)).to_csv(
                ("timestamp", "payload"),
                (("now", "two, fields"),),
            )
            self.assertEqual(
                output_file.read_text(encoding="utf-8"),
                'timestamp,payload\nnow,"two, fields"\n',
            )

            with self.assertRaises(OSError):
                Reporter(temp_dir).to_csv(("header",), (("row",),))

    def test_dns_analysis_summaries_include_the_log_paths(self) -> None:
        with (
            patch("netsleuth.commands.cli.read_packets", return_value=[]),
            patch("netsleuth.commands.cli.Analyser") as analyser,
            patch("netsleuth.commands.cli.console_success") as success,
        ):
            analyser.return_value.dns_nxdomain.return_value = 2
            cli.dns_nxdomain_analysis({"<capture.pcap>": "capture.pcap"})
            success.assert_called_once_with(
                f"Found 2 DNS NX Domains\nSee {cli.DNS_NX_DOMAIN_LOG} for details"
            )

        with (
            patch("netsleuth.commands.cli.read_packets", return_value=[]),
            patch("netsleuth.commands.cli.Analyser") as analyser,
            patch("netsleuth.commands.cli.console_success") as success,
        ):
            analyser.return_value.dns_query_names.return_value = 3
            cli.dns_query_names_analysis({"<capture.pcap>": "capture.pcap"})
            success.assert_called_once_with(
                f"Found 3 large query names\nSee {cli.DNS_LARGE_QRY_NAMES_LOG} for details"
            )

    def test_fast_flux_summary_handles_zero_start_timestamp(self) -> None:
        flagged_domain = {
            "domain": "example.test",
            "unique_ips_in_window": 5,
            "window_start": 0.0,
            "window_end": 10.0,
            "total_unique_ips": 6,
            "median_ttl": 30,
        }

        with (
            patch("netsleuth.commands.cli.read_packets", return_value=[]),
            patch("netsleuth.commands.cli.Analyser") as analyser,
            patch("netsleuth.commands.cli.log") as log,
            patch("netsleuth.commands.cli.console_success"),
        ):
            analyser.return_value.dns_flux.return_value = [flagged_domain]
            cli.dns_flux_analysis({"<capture.pcap>": "capture.pcap"})

        log.assert_called_once()
        self.assertIn("unique_IPs_in_10s=5", log.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
