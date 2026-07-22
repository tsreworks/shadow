"""Lance pytest et écrit la sortie complète dans pytest_out.txt."""
import subprocess, sys, os, pathlib
here = pathlib.Path(__file__).resolve().parent
os.chdir(here)
log = here / "pytest_out.txt"
log.write_text("STARTING\n", encoding="utf-8")
try:
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short",
         "-p", "no:cacheprovider"],
        capture_output=True, timeout=300)
    out = (r.stdout or b'').decode('utf-8', errors='replace')
    err = (r.stderr or b'').decode('utf-8', errors='replace')
    log.write_text(
        f"RC={r.returncode}\n\n=== STDOUT ===\n{out}\n\n=== STDERR ===\n{err}",
        encoding="utf-8")
except Exception as e:
    log.write_text(f"EXCEPTION: {e!r}", encoding="utf-8")
