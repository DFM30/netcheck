import csv
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as folder:
    def run(*args):
        return subprocess.run([str(exe), *args], cwd=folder, capture_output=True)

    for args in [("--intervalo", "999"), ("--testes", "0"), ("--testes", "4x"),
                 ("--intervalo",), ("--demo", "--testes", "2")]:
        assert run(*args).returncode == 1
    for _ in range(2):
        run("--demo").check_returncode()
    assert not (Path(folder) / "netcheck.csv").exists()
    with (Path(folder) / "netcheck-demo.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 12
    assert [r["evento"] for r in rows] == ["", "", "", "ALERTA", "", "RECUPERADO"] * 2
    assert [r["alerta_ativo"] for r in rows] == list("000110") * 2
    assert [r["falhas_seguidas"] for r in rows] == list("012340") * 2
    assert [r["rtt_ms"] for r in rows] == ["12", "", "", "", "", "18"] * 2
print("OK")
