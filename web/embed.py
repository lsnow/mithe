"""Bundle local UI files as NUL-terminated C arrays; no runtime document root."""
from pathlib import Path
import sys

with Path(sys.argv[1]).open('w', encoding='ascii') as out:
    for path in map(Path, sys.argv[2:]):
        data = path.read_bytes()
        print('static const char', path.name.replace('.', '_') + '[] =', file=out)
        for start in range(0, len(data), 24):
            chunk = ''.join(f'\\{byte:03o}' for byte in data[start:start + 24])
            print(f'    "{chunk}"', file=out)
        print(';', file=out)
