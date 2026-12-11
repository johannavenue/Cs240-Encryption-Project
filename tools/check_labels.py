#!/usr/bin/env python3
"""Static sanity check for a built MIPS file: duplicate labels, jumps/branches/la
to labels that don't exist, and the first .text instruction. NOT a substitute for
assembling in MARS, but it catches the usual merge mistakes between two people's files."""
import re, sys
src = open(sys.argv[1]).read().splitlines()
labels, uses, errors = {}, [], []
first_text = None
in_text = False
for n, raw in enumerate(src, 1):
    line = raw.split('#')[0].strip()
    if not line: continue
    while True:
        m = re.match(r'([A-Za-z_]\w*):\s*(.*)', line)
        if not m: break
        name, line = m.group(1), m.group(2).strip()
        if name in labels: errors.append(f"line {n}: duplicate label '{name}' (first at line {labels[name]})")
        labels[name] = n
    if not line: continue
    if line.startswith('.'):
        d = line.split()[0]
        if d == '.text': in_text = True
        elif d == '.data': in_text = False
        continue
    op = line.split()[0]
    args = [a.strip() for a in line[len(op):].split(',')] if len(line) > len(op) else []
    if in_text and first_text is None: first_text = (n, line)
    if op in ('j', 'jal') and args: uses.append((n, args[0]))
    elif op in ('beq', 'bne') and len(args) == 3: uses.append((n, args[2]))
    elif op in ('beqz', 'bnez', 'bgtz', 'bltz', 'blez', 'bgez') and len(args) == 2: uses.append((n, args[1]))
    elif op == 'la' and len(args) == 2: uses.append((n, re.split(r'[+(]', args[1])[0].strip()))
for n, t in uses:
    if not re.match(r'[A-Za-z_]\w*$', t): continue
    if t not in labels: errors.append(f"line {n}: '{t}' is used but never defined")
if 'main' not in labels: errors.append("no 'main' label")
if errors:
    print("\n".join(errors)); sys.exit(1)
print(f"label check OK: {len(labels)} labels, first instruction at line {first_text[0]}: {first_text[1]}")
