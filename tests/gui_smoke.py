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
    subprocess.run([str(exe), "--self-test"], cwd=launch if sys.platform=="win32" else folder, timeout=150, check=True)
    assert not (Path(folder) / "netcheck-gui.csv").exists()
    assert not (Path(folder) / "netcheck-rede.txt").exists()
    report=(Path(folder) / "netcheck-demo.txt").read_text(encoding="utf-8")
    assert report.count("SIMULACAO") == 2 and "CHECKS_OK" in report and "Salto 2" in report
    with (Path(folder) / "netcheck-gui-demo.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert [r["event"] for r in rows if r["module"] == "ping"] == [
        "", "", "", "ALERT", "", "RECOVERED"
    ]
    assert any(r["event"] == "CHECKS_OK" for r in rows)
    assert any(r["status"] == "DESTINATION_REACHED" for r in rows)
print("GUI simulation smoke test passed")
