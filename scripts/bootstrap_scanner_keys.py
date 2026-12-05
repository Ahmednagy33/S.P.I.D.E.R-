"""Fill the two private scanner API keys in an existing .env without printing secrets."""
from pathlib import Path
import secrets

path = Path(__file__).resolve().parents[1] / '.env'
if not path.is_file():
    raise SystemExit('Create .env from .env.example first.')
lines = path.read_text().splitlines()
keys = ('ZAP_API_KEY', 'SCANNER_API_KEY')
seen = set()
out = []
for line in lines:
    key, marker, value = line.partition('=')
    if marker and key in keys:
        if key in seen:
            continue
        seen.add(key)
        out.append(f'{key}={value or secrets.token_hex(32)}')
    else:
        out.append(line)
for key in keys:
    if key not in seen:
        out.append(f'{key}={secrets.token_hex(32)}')
path.write_text('\n'.join(out) + '\n')
path.chmod(0o600)
print('Scanner keys are configured in .env (values not displayed).')
