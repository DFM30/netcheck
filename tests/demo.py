import csv
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as folder:
    launch = Path(folder) / "outro local"
    launch.mkdir()
    exe = Path(shutil.copy2(exe, Path(folder) / exe.name))
    def run(*args):
        return subprocess.run([str(exe), *args], cwd=launch if sys.platform=="win32" else folder, capture_output=True)

    for args in [("--intervalo", "999"), ("--testes", "0"), ("--testes", "4x"),
                 ("--intervalo",), ("--demo", "--testes", "2"),
                 ("--diagnose", "--flush-dns"), ("--diagnosticar", "--limpar-dns"), ("--interval", "999"), ("--tests", "0")]:
        assert run(*args).returncode == 1
    for alias in ("--help","--ajuda","--version","--versao"):
        assert b"1.0.1" in run(alias).stdout
    for alias in ("--simular","--simulate"):
        run(alias).check_returncode()
    assert not (Path(folder) / "netcheck-rrs.csv").exists()
    with (Path(folder) / "netcheck-rrs-demo.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    ping = [r for r in rows if r["module"] == "ping"]
    assert len(ping) == 12
    assert [r["event"] for r in ping] == ["", "", "", "ALERT", "", "RECOVERED"] * 2
    assert sum(r["event"] == "POSSIBLE_UPSTREAM_OR_TARGET_FAILURE" for r in rows) == 2
    for module in ["interfaces", "adapter", "route", "gateway", "internet", "dns", "tcp", "trace/1", "trace/2", "rrs"]:
        assert sum(r["module"] == module for r in rows) == 2
    assert all(r["status"] == "HOP_REACHED" for r in rows if r["module"] == "trace/1")
    assert all(r["status"] == "NO_RESPONSE" for r in rows if r["module"] == "trace/2")
print("Demo tests passed")
