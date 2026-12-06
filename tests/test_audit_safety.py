"""Regression coverage for the read-only Audit boundary around S5 NRPT writes.

The Linux source checks run everywhere. The child-process test runs only on
Windows and mocks the NRPT writer, so it detects a write attempt without
changing host networking state.
"""
import base64
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"


class AuditMutationSafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = POC.read_text(encoding="utf-8")

    def test_audit_latches_plan_only_before_phase_dispatch(self):
        preamble = self.source.split("# Script-scope handles", 1)[1].split(
            "# ------------------------------------------------ S1-A1", 1
        )[0]
        self.assertRegex(
            preamble,
            r"\$script:PlanOnlyActive\s*=\s*\[bool\]\(\$PlanOnly\s+-or\s+"
            r"\$WhatIfPreference\s+-or\s+\$Mode\s+-eq\s+'Audit'\)",
            "Audit must enter plan-only before any phase body can run",
        )

    def test_s5_plan_only_return_precedes_nrpt_writer(self):
        body = self.source.split("        'S5' {", 1)[1].split("        'S7' {", 1)[0]
        gate = body.index("if ($WhatIfPreference -or $script:PlanOnlyActive)")
        plan_return = body.index("return", gate)
        writer = body.index("Add-DnsClientNrptRule")
        self.assertLess(gate, plan_return)
        self.assertLess(
            plan_return,
            writer,
            "S5 must stop after describing the plan and before the mutation cmdlet",
        )

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is unavailable on this host")
    def test_default_and_s5_audit_do_not_call_mocked_nrpt_writer(self):
        powershell = shutil.which("powershell.exe")
        self.assertIsNotNone(powershell, "Windows PowerShell 5.1 executable not found")

        def quote(value):
            return "'" + str(value).replace("'", "''") + "'"

        for label, phase_args in (("default", ""), ("s5", "-Mode Audit -Phase S5")):
            with self.subTest(mode=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                marker = root / "nrpt-writer-called.txt"
                journals = root / "journals"
                ps = (
                    "function global:Get-DnsClientNrptRule { param([string]$Name); return @() }\n"
                    "function global:Add-DnsClientNrptRule { "
                    "[System.IO.File]::WriteAllText($env:ATP_AUDIT_MARKER, 'called'); "
                    "throw 'mock NRPT write observed' }\n"
                    f"& {quote(POC)} -JournalPath {quote(journals)} {phase_args}\n"
                )
                encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
                env = os.environ.copy()
                env["ATP_AUDIT_MARKER"] = str(marker)
                result = subprocess.run(
                    [powershell, "-NoLogo", "-NoProfile", "-NonInteractive",
                     "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(
                    result.returncode, 0,
                    f"{label} Audit child exited {result.returncode}:\n{result.stdout}\n{result.stderr}",
                )
                self.assertFalse(
                    marker.exists(),
                    f"{label} Audit called the mocked NRPT writer:\n{result.stdout}\n{result.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
