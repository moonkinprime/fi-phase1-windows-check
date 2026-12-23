import os, pathlib, subprocess


def test_pg(tmp_path):
    exe = pathlib.Path(os.environ["FI_PG_BIN"]) / "postgres.exe"
    assert b"18.7" in subprocess.run([exe, "--version"], capture_output=True).stdout
    assert "test_tmp" in str(tmp_path)
