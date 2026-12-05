#!/usr/bin/env python3
"""Turns cursor-addressed serial output (Limine's menu and messages, which paint the screen with
`ESC[row;colH` moves) into a plain transcript, in the order it was written:

    tools/serial_text.py LOG [LOG ...]

A screen-painting bootloader looks like a hang in a raw log: its panic text is there, but split
into one escape sequence per character. Here each run of writes to one row becomes one line,
emitted when the cursor leaves that row or the screen is cleared. Colour codes are dropped;
ordinary text and newlines (the kernel's own output) pass through.
"""
import re
import sys

TOKEN = re.compile(r'\x1b\[(\d+);(\d+)H|\x1b\[2J|\x1b\[[0-9;?]*[A-Za-z]|(.)', re.S)


def transcript(raw):
    out, line, row = [], {}, None

    def flush():
        if line:
            text = ''.join(line.get(i, ' ') for i in range(1, max(line) + 1)).rstrip()
            if text.strip():
                out.append(text)
            line.clear()

    col = 1
    for m in TOKEN.finditer(raw):
        if m.group(1):
            new_row, col = int(m.group(1)), int(m.group(2))
            if new_row != row:
                flush()
                row = new_row
        elif m.group(0) == '\x1b[2J':
            flush()
        elif m.group(3) is not None:
            ch = m.group(3)
            if ch == '\n':
                flush()
                col = 1
            elif ch >= ' ':
                line[col] = ch
                col += 1
    flush()
    return out


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for path in sys.argv[1:]:
        with open(path, 'rb') as f:
            raw = f.read().decode('latin-1')
        print('\n'.join(transcript(raw)))


if __name__ == '__main__':
    main()
