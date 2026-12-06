import re
import sys
from pathlib import Path
from . import lint, timestamp

def main(args: list[str]) -> int:
    values = {}
    path = None
    i = 0
    try:
        while i < len(args):
            arg = args[i]
            if arg.startswith('-'):
                if arg not in ('--namespace', '--at', '--local-offset') or arg in values or i + 1 == len(args) or args[i+1].startswith('--'):
                    raise ValueError('invalid arguments')
                values[arg] = args[i+1]
                i += 2
            else:
                if path is not None: raise ValueError('extra file argument')
                path = arg
                i += 1
        if path is None: raise ValueError('missing file argument')
        namespace = values.get('--namespace', 'git')
        if not namespace or any(ord(c) <= 32 or ord(c) == 127 for c in namespace): raise ValueError('invalid namespace')
        match = re.fullmatch(r'([+-])([01][0-9]|2[0-3]):([0-5][0-9])', values.get('--local-offset', '+00:00'))
        if not match: raise ValueError('invalid local offset')
        offset = (int(match[2]) * 60 + int(match[3])) * 60 * (1 if match[1] == '+' else -1)
        at = timestamp(values['--at'], require_zone=True)[0] if '--at' in values else None
        file = Path(path)
        if not file.is_file(): raise ValueError('file is not a regular file')
        content = file.read_bytes().decode('utf-8', errors='strict')
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        print('error: ' + str(exc).replace('\n', ' ').replace('\r', ' '), file=sys.stderr)
        return 2
    findings = lint(content, namespace, at, offset)
    for finding in findings: print(finding)
    return 1 if findings else 0

def main_cli() -> int:
    return main(sys.argv[1:])

if __name__ == '__main__':
    sys.exit(main_cli())
