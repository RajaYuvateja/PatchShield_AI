"""Host diagnostics (INTENTIONALLY VULNERABLE: OS command injection)."""
import subprocess


def ping_host(host):
    result = subprocess.run('python -c "import sys; print(sys.argv[1], sys.argv[2])" pinging ' + host, shell=True, capture_output=True, text=True)
    return result.stdout.strip()
