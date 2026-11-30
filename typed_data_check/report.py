from typing import List, Tuple


def render(findings: List[Tuple[str, str]], grant_lines: List[str]) -> Tuple[str, int]:
    lines = [rule + ': ' + detail for rule, detail in findings] + grant_lines
    lines.append('summary: {} findings, {} grants'.format(len(findings), len(grant_lines)))
    return '\n'.join(lines) + '\n', int(bool(findings))
