import re
import sys
from typing import BinaryIO, List, Optional, TextIO
from .load import InputError, decode_text, read_text
from .typed import check_request, parse_json
from .grants import grant_report
from .report import render


def main(argv: List[str], stdout: TextIO, stderr: TextIO, stdin: Optional[BinaryIO] = None) -> int:
    try:
        options = {}
        files = []
        i = 0
        while i < len(argv):
            arg = argv[i]
            if arg in ('--chain-id', '--now', '--max-window'):
                if arg in options:
                    raise InputError(arg + ' given twice')
                if i + 1 == len(argv):
                    raise InputError(arg + ' needs a value')
                i += 1
                if not re.match(r'\A[0-9]{1,80}\Z', argv[i]):
                    raise InputError(arg + ' must be a whole number')
                options[arg] = int(argv[i])
            elif arg.startswith('-') and arg != '-':
                raise InputError('unknown option')
            else:
                files.append(arg)
            i += 1
        if len(files) != 1:
            raise InputError('expected one FILE argument')
        if files[0] == '-':
            try:
                text = decode_text((stdin if stdin is not None else sys.stdin.buffer).read(1048577))
            except OSError:
                raise InputError('cannot read input')
        else:
            text = read_text(files[0])
        doc = parse_json(text)
        findings = check_request(doc, options.get('--chain-id'))
        grants = []
        if not any(rule == 'malformed' for rule, detail in findings):
            grants, extra = grant_report(doc, options.get('--now'), options.get('--max-window', 3600))
            findings.extend(extra)
        output, code = render(findings, grants)
        stdout.write(output)
        return code
    except InputError as error:
        stderr.write('error: ' + str(error) + '\n')
        return 2


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer))
