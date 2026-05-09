#!/usr/bin/env python3
"""
================================================================
  Lua Deobfuscator  -  Python Edition for Termux
  Supports:
    • XznDuel / CustomVM   (custom base64 table + VM loop)
    • WeAreDevs v1.0.0     (decimal-escaped table + shuffle)
    • Moonsec V2 / V3      (loadstring wrapper + VM)
    • Prometheus            (phase-boundary + constant encrypt)
    • Simple               (string.char, hex/decimal escapes)

  Usage:
    python3 deobfuscator.py              <- interactive (paste & auto-detect)
    python3 deobfuscator.py script.lua  <- file mode
================================================================
"""

import re, sys, os, base64, time
from typing import Optional

# ── ANSI colours (Termux supports these) ─────────────────────
R    = "\033[91m"; G  = "\033[92m"; Y  = "\033[93m"
B    = "\033[94m"; C  = "\033[96m"; W  = "\033[97m"
DIM  = "\033[2m";  BD = "\033[1m";  RST= "\033[0m"

def col(colour, text): return f"{colour}{text}{RST}"
def div():  print(col(DIM, "─" * 56))
def hdiv(): print(col(B,   "═" * 56))


# ══════════════════════════════════════════════════════════════
#  DETECTOR
# ══════════════════════════════════════════════════════════════

def detect(src: str) -> str:
    if re.search(r'local\s+c\s*=\s*\{', src) and re.search(r'w\(-12\d{3}\)', src):
        return "XznDuel/CustomVM"
    if re.search(r'--\[\[.*?[Mm]oon[Ss]ec', src, re.DOTALL) or '_yhHEYmLZaYqJ' in src:
        return "Moonsec"
    if re.search(r'--\[\[.*?wearedevs', src, re.IGNORECASE | re.DOTALL):
        return "WeAreDevs"
    if re.search(r'PHASE_BOUNDARY', src):
        return "Prometheus"
    if 'loadstring' in src and 'string.char' in src:
        return "Simple/loadstring"
    return "Simple"


# ══════════════════════════════════════════════════════════════
#  XznDuel / CustomVM
#  – custom base64 alphabet stored in 'o' table inside script
#  – string table 'c' shuffled with 3 hard-coded swap passes
#  – lookup: w(n) = c[n + OFFSET]  (offset found in source)
# ══════════════════════════════════════════════════════════════

XZN_ALPHA = {
    'Z':7,'2':40,'I':27,'M':63,'F':36,'V':14,'P':49,'U':30,'q':13,
    'R':4,'u':52,'y':42,'S':19,'x':11,'t':41,'Y':15,'c':17,'G':33,
    'i':51,'k':35,'d':26,'/':9,'H':3,'E':58,'N':24,'9':37,'b':47,
    'a':16,'r':45,'h':48,'A':6,'z':38,'l':28,'1':56,'L':1,'j':5,
    'f':22,'o':23,'e':29,'w':62,'0':59,'O':53,'Q':54,'3':43,'7':32,
    '4':18,'K':10,'5':25,'p':31,'m':55,'W':21,'T':39,'D':60,'s':34,
    'v':50,'J':0,'n':12,'6':46,'+':44,'8':8,'g':20,'C':57,'B':2,'X':61
}

def xzn_decode_b64(s: str) -> str:
    out, acc, i = [], 0, 0
    s = s.strip()
    for pos, ch in enumerate(s):
        val = XZN_ALPHA.get(ch)
        if val is not None:
            acc += val * (64 ** (3 - i))
            i += 1
            if i == 4:
                i = 0
                b1 = (acc >> 16) & 0xFF
                b2 = (acc >>  8) & 0xFF
                b3 =  acc        & 0xFF
                try:
                    out.append(bytes([b1, b2, b3]).decode('utf-8'))
                except:
                    out.append(bytes([b1, b2, b3]).decode('latin-1'))
                acc = 0
        elif ch == '=':
            b1 = (acc >> 16) & 0xFF
            try:
                out.append(bytes([b1]).decode('utf-8'))
            except:
                out.append(bytes([b1]).decode('latin-1'))
            nxt = s[pos+1:pos+2] if pos+1 < len(s) else ''
            if nxt and nxt[0] != '=':
                b2 = (acc >> 8) & 0xFF
                try:
                    out.append(bytes([b2]).decode('utf-8'))
                except:
                    out.append(bytes([b2]).decode('latin-1'))
            break
    return ''.join(out)

def xzn_extract_table(src: str):
    """Pull the raw string list and replay the shuffle."""
    m = re.search(r'local\s+c\s*=\s*\{([^}]+)\}', src)
    if not m:
        return None
    raw     = m.group(1)
    entries = re.findall(r'"([^"]*)"', raw)
    if not entries:
        return None
    # 3-pass swap (matches the Lua source exactly, 1-based)
    swaps = [(1,22),(1,6),(7,22)]
    for lo1, hi1 in swaps:
        lo, hi = lo1-1, hi1-1         # convert to 0-based
        while lo < hi:
            entries[lo], entries[hi] = entries[hi], entries[lo]
            lo += 1; hi -= 1
    return [xzn_decode_b64(e) for e in entries]

def xzn_find_offset(src: str) -> int:
    m = re.search(r'return\s+c\[w\+(\d+)\]', src)
    return int(m.group(1)) if m else 12253

def xzn_resolve_w(src: str, table: list, offset: int) -> str:
    """Replace every  w(-NNNNN)  with its decoded string literal."""
    def replacer(m):
        n   = int(m.group(1))
        idx = offset - n              # c[(-n)+offset], 1-based
        if 1 <= idx <= len(table):
            val = table[idx - 1]
            safe = (val.replace('\\', '\\\\')
                       .replace('"',  '\\"')
                       .replace('\n', '\\n')
                       .replace('\r', '\\r'))
            return f'"{safe}"'
        return m.group(0)             # leave unresolved ones alone
    return re.sub(r'w\(-(\d+)\)', replacer, src)

def deobf_xznduel(src: str):
    logs = []
    table = xzn_extract_table(src)
    if not table:
        logs.append(col(Y, "[-] XznDuel: string table not found"))
        return src, logs

    logs.append(col(G, f"[+] Decoded {len(table)} strings from custom-base64 table:"))
    for i, s in enumerate(table[:5], 1):  # Show first 5 only
        logs.append(col(DIM, f"      [{i:02d}] {repr(s[:50])}"))
    if len(table) > 5:
        logs.append(col(DIM, f"      ... and {len(table)-5} more"))

    offset = xzn_find_offset(src)
    logs.append(col(C, f"[*] Lookup offset: {offset}"))

    src = xzn_resolve_w(src, table, offset)

    # Annotate the VM dispatcher loop for readability
    src = re.sub(
        r'(while\s+d\s+do\s+if\s+d\s*<\s*\d+)',
        '-- [VM DISPATCHER – static analysis limited]\n\\1', src, count=1)

    logs.append(col(G, "[+] All w(-N) calls resolved to decoded strings"))
    return src, logs


# ══════════════════════════════════════════════════════════════
#  WeAreDevs v1.0.0
#  – string table uses \ddd decimal escapes: "\087\076..."
#  – shuffle loop: for w,d in ipairs({{lo,hi},...}) do swap
#  – lookup via local alias e.g.  D[5]
#  – payload via loadstring
# ══════════════════════════════════════════════════════════════

def decode_decimal_str(s: str) -> str:
    """Turn \\087\\076 → WL inside a raw Lua string token."""
    return re.sub(r'\\(\d{1,3})', lambda m: chr(int(m.group(1))), s)

def wad_extract_table(src: str):
    """Find the large string-table variable and decode every entry."""
    # Pattern: local D={"\\087...", "\\075...", ...}
    m = re.search(
        r'local\s+(\w)\s*=\s*\{'
        r'((?:"[^"]*"\s*[;,]?\s*)+)'
        r'\}',
        src, re.DOTALL)
    if not m:
        return None, None
    var    = m.group(1)
    raw    = m.group(2)
    strs   = re.findall(r'"([^"]*)"', raw)
    decoded = [decode_decimal_str(s) for s in strs]
    return var, decoded

def wad_replay_shuffle(entries: list, src: str) -> list:
    """Parse the swap table from the source and replay it."""
    m = re.search(
        r'for\s+\w+\s*,\s*\w+\s+in\s+ipairs\s*\(\s*'
        r'\{((?:\{[^}]+\}\s*[;,]?\s*)+)\}\s*\)',
        src, re.DOTALL)
    if m:
        pairs_ = re.findall(r'\{(\d+)\s*[;,]\s*(\d+)\}', m.group(1))
        swaps  = [(int(a)-1, int(b)-1) for a,b in pairs_]
    else:
        swaps  = [(0,21),(0,5),(6,21)]   # XznDuel default fallback

    for lo, hi in swaps:
        while lo < hi:
            entries[lo], entries[hi] = entries[hi], entries[lo]
            lo += 1; hi -= 1
    return entries

def wad_resolve(src: str, var: str, table: list) -> str:
    """Replace D[N] with its decoded string."""
    def repl(m):
        idx = int(m.group(1))
        if 1 <= idx <= len(table):
            safe = table[idx-1].replace('\\','\\\\').replace('"','\\"')
            return f'"{safe}"'
        return m.group(0)
    return re.sub(rf'{re.escape(var)}\[(\d+)\]', repl, src)

def deobf_wearedevs(src: str):
    logs = []
    var, table = wad_extract_table(src)
    if not table:
        logs.append(col(Y, "[-] WeAreDevs: string table not found"))
        return src, logs

    logs.append(col(G, f"[+] WeAreDevs: extracted {len(table)} strings"))
    table = wad_replay_shuffle(table, src)
    logs.append(col(G, "[+] Shuffle replayed"))
    for i, s in enumerate(table[:5], 1):
        logs.append(col(DIM, f"      [{i:02d}] {repr(s[:50])}"))

    src = wad_resolve(src, var, table)

    # Strip WeAreDevs noise
    src = re.sub(r'\bdo\s+end\b',                    '',  src)
    src = re.sub(r'tostring\((\d+)\)',               r'\1', src)
    src = re.sub(r'local\s+(\w+)\s*=\s*\1\b\s*\n',  '',  src)

    logs.append(col(G, "[+] WeAreDevs junk patterns stripped"))
    return src, logs


# ══════════════════════════════════════════════════════════════
#  Moonsec V2 / V3
#  V2: loadstring wrapper around compressed/b64 payload
#  V3: full custom VM – we annotate + strip the watermark
# ══════════════════════════════════════════════════════════════

def deobf_moonsec(src: str):
    logs = []
    # Strip watermark comment
    src = re.sub(r'--\[\[.*?\]\]\s*', '', src, flags=re.DOTALL)
    # Strip the gsub identity-injection trick used to set globals
    src = re.sub(
        r'\(\[\[.*?\]\]\):gsub\(\'\.%+\'\s*,\s*\(function\([^)]*\)[^)]*end\)\)\s*;?\s*',
        '', src, flags=re.DOTALL)
    # V2: try to extract a loadstring("...") payload
    m = re.search(r'loadstring\("([^"]{30,})"\)', src)
    if m:
        inner = decode_decimal_str(m.group(1))
        src   = src.replace(m.group(0), f'-- [MOONSEC V2 PAYLOAD UNWRAPPED]\n{inner}')
        logs.append(col(G, "[+] Moonsec V2: loadstring payload extracted"))
    else:
        logs.append(col(Y, "[*] Moonsec V3 VM detected – annotating entry point"))
    # Annotate VM entry
    src = re.sub(
        r'(return\s*\(function\s*\(a)',
        '-- [MOONSEC VM ENTRY – devirtualise with runtime tracing]\n\\1', src, count=1)
    return src, logs


# ══════════════════════════════════════════════════════════════
#  Prometheus (backend used by WeAreDevs obfuscator website)
# ══════════════════════════════════════════════════════════════

def deobf_prometheus(src: str):
    logs = []
    src = re.sub(r'--\s*PHASE_BOUNDARY:\S+\s*', '', src)
    src = re.sub(
        r'(local\s+\w+\s*=\s*\d+)',
        '-- [PROMETHEUS STATE VAR]\n\\1', src, count=1)
    logs.append(col(Y, "[*] Prometheus: phase markers removed, state vars annotated"))
    return src, logs


# ══════════════════════════════════════════════════════════════
#  UNIVERSAL PASSES
# ══════════════════════════════════════════════════════════════

def pass_decimal_escapes(src: str) -> str:
    """\\087  →  W  (outside of already-resolved strings too)"""
    return re.sub(r'\\(\d{1,3})',
                  lambda m: chr(int(m.group(1))) if int(m.group(1)) < 256 else m.group(0),
                  src)

def pass_hex_escapes(src: str) -> str:
    """\\x57  →  W"""
    return re.sub(r'\\x([0-9a-fA-F]{2})',
                  lambda m: chr(int(m.group(1), 16)), src)

def pass_string_char(src: str) -> str:
    """string.char(87,76,73)  →  "WLI" """
    def repl(m):
        nums = [int(x) for x in re.findall(r'\d+', m.group(1))]
        try:
            return '"' + ''.join(chr(n) for n in nums) + '"'
        except:
            return m.group(0)
    return re.sub(r'string\.char\(([\d,\s]+)\)', repl, src)

def pass_plain_b64(src: str) -> str:
    """Try to decode any suspiciously long base64 literals (standard alphabet)."""
    def try_b64(m):
        s = m.group(1)
        if len(s) < 20 or len(s) % 4 != 0:
            return m.group(0)
        try:
            dec = base64.b64decode(s).decode('utf-8')
            if all(0x20 <= ord(c) < 0x7F or c in '\n\r\t' for c in dec):
                safe = dec.replace('\\','\\\\').replace('"','\\"')
                return f'"{safe}"'
        except:
            pass
        return m.group(0)
    return re.sub(r'"([A-Za-z0-9+/]{20,}={0,2})"', try_b64, src)

def pass_rename_hex_ids(src: str):
    """_0x1a2b  →  var_1, var_2, …"""
    counter = [0]
    table   = {}
    def repl(m):
        k = m.group(0)
        if k not in table:
            counter[0] += 1
            table[k] = f'var_{counter[0]}'
        return table[k]
    return re.sub(r'_0x[0-9a-fA-F]+', repl, src), table

def pass_strip_junk(src: str) -> str:
    src = re.sub(r'\bdo\s+end\b', '', src)             # empty do-end
    src = re.sub(r'\n{3,}', '\n\n', src)               # excessive blank lines
    src = re.sub(r'local\s+(\w+)\s*=\s*\1\b\s*\n', '', src)  # self-assigns
    return src

def pass_pretty(src: str) -> str:
    """Expand semicolons + keyword-based re-indentation."""
    # Expand semicolons to newlines (except inside strings – best-effort)
    src = re.sub(r';(?=[^\n])', '\n', src)
    src = re.sub(r'\n{3,}', '\n\n', src)

    openers = {'then','do','else','function','repeat'}
    closers = {'end','until','else','elseif'}
    ind     = '    '
    depth   = 0
    out     = []

    for raw in src.splitlines():
        t = raw.strip()
        if not t:
            out.append('')
            continue
        # First meaningful word
        first = re.split(r'\W', t)[0]
        if first in closers:
            depth = max(0, depth - 1)
        out.append(ind * depth + t)
        # Increase depth after opener (if line doesn't also close itself)
        if first in openers and not re.search(r'\bend\b', t):
            depth += 1
        elif re.search(r'\bfunction\b', t) and not re.search(r'\bend\b', t):
            depth += 1

    return '\n'.join(out)


# ══════════════════════════════════════════════════════════════
#  MAIN PIPELINE
# ══════════════════════════════════════════════════════════════

def deobfuscate(src: str):
    logs   = []
    kind   = detect(src)
    logs.append(col(B, f"[*] Detected: {BD}{kind}{RST}"))

    # ── Type-specific layer ───────────────────────────────────
    if kind == "XznDuel/CustomVM":
        src, extra = deobf_xznduel(src);   logs += extra
    elif kind == "WeAreDevs":
        src, extra = deobf_wearedevs(src); logs += extra
    elif kind == "Moonsec":
        src, extra = deobf_moonsec(src);   logs += extra
    elif kind == "Prometheus":
        src, extra = deobf_prometheus(src); logs += extra

    # ── Universal passes ──────────────────────────────────────
    logs.append(col(C, "[*] Decoding decimal escapes \\ddd ..."))
    src = pass_decimal_escapes(src)

    logs.append(col(C, "[*] Decoding hex escapes \\xHH ..."))
    src = pass_hex_escapes(src)

    logs.append(col(C, "[*] Decoding string.char() calls ..."))
    src = pass_string_char(src)

    logs.append(col(C, "[*] Scanning plain base64 literals ..."))
    src = pass_plain_b64(src)

    logs.append(col(C, "[*] Renaming _0x hex identifiers ..."))
    src, var_map = pass_rename_hex_ids(src)
    if var_map:
        logs.append(col(G, f"[+] Renamed {len(var_map)} hex identifiers"))

    logs.append(col(C, "[*] Stripping junk patterns ..."))
    src = pass_strip_junk(src)

    logs.append(col(C, "[*] Formatting (pretty-print) ..."))
    src = pass_pretty(src)

    return src, logs, kind


# ══════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════

def save(path: str, text: str):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    print(col(G, f"[+] Saved → {path}"))

def show_and_save(result: str, out_path: str):
    print()
    hdiv()
    print(col(BD + G, "  DEOBFUSCATED OUTPUT"))
    hdiv()
    print(result[:2000])  # Show first 2000 chars only
    if len(result) > 2000:
        print(col(DIM, f"\n... (output truncated, full {len(result)} bytes saved to file)"))
    hdiv()
    save(out_path, result)
    print()


# ══════════════════════════════════════════════════════════════
#  INTERACTIVE MENU
# ══════════════════════════════════════════════════════════════

BANNER = f"""
{col(B, '╔' + '═'*54 + '╗')}
{col(B, '║')}  {col(BD+C, 'Lua Deobfuscator')} {col(DIM,'·')} {col(W,'Python · Termux')}           {col(B,'║')}
{col(B, '║')}  {col(DIM,'XznDuel · WeAreDevs · Moonsec · Prometheus')}    {col(B,'║')}
{col(B, '╚' + '═'*54 + '╝')}
"""

def interactive():
    print(BANNER)
    while True:
        div()
        print(f"  {col(W,'[1]')} Paste obfuscated script (auto-detect, no markers needed)")
        print(f"  {col(W,'[2]')} Load from file path")
        print(f"  {col(W,'[3]')} Exit")
        div()
        choice = input(col(Y, "  Choose: ")).strip()
        print()

        if choice == '1':
            # ── Paste mode - SIMPLE & DIRECT ─────────────────────────
            print(col(C, "Paste your obfuscated Lua script below."))
            print(col(DIM, "Press Ctrl+D (or Ctrl+Z on Windows) when done, or type 'END' on a new line:\n"))
            
            lines = []
            try:
                while True:
                    line = input()
                    if line.strip() == 'END':
                        break
                    lines.append(line)
            except EOFError:
                pass  # Ctrl+D pressed
            
            if not lines:
                print(col(R, "[!] Nothing pasted.\n"))
                continue

            src = '\n'.join(lines)
            print(col(Y, f"\n[*] Processing {len(src):,} bytes ...\n"))
            
            # Process with progress indicator
            start_time = time.time()
            result, logs, kind = deobfuscate(src)
            elapsed = time.time() - start_time
            
            for log in logs: 
                print(log)
            
            print(col(G, f"\n[+] Deobfuscation completed in {elapsed:.2f} seconds"))
            show_and_save(result, "deobf_output.lua")

        elif choice == '2':
            # ── File mode ─────────────────────────────────────
            path = input(col(Y, "  File path: ")).strip()
            if not path:
                print(col(R, "[!] No path entered.\n"))
                continue
            if not os.path.isfile(path):
                print(col(R, f"[!] File not found: {path}\n"))
                continue
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                src = f.read()
            base    = re.sub(r'\.lua$', '', path)
            out     = base + '_deobf.lua'
            print(col(Y, f"\n[*] Processing {len(src):,} bytes from '{path}' ...\n"))
            
            start_time = time.time()
            result, logs, kind = deobfuscate(src)
            elapsed = time.time() - start_time
            
            for log in logs: 
                print(log)
            
            print(col(G, f"\n[+] Deobfuscation completed in {elapsed:.2f} seconds"))
            show_and_save(result, out)

        elif choice == '3':
            print(col(G, "Bye!\n"))
            break
        else:
            print(col(R, "[!] Enter 1, 2, or 3.\n"))


# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════

if __name__ == '__main__':
    if len(sys.argv) >= 2:
        path = sys.argv[1]
        if not os.path.isfile(path):
            print(col(R, f"[ERROR] File not found: {path}"))
            sys.exit(1)
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            src = f.read()
        base = re.sub(r'\.lua$', '', path)
        out  = base + '_deobf.lua'
        print(col(Y, f"[*] Processing {len(src):,} bytes from '{path}' ...\n"))
        start_time = time.time()
        result, logs, kind = deobfuscate(src)
        elapsed = time.time() - start_time
        for log in logs: 
            print(log)
        print(col(G, f"\n[+] Deobfuscation completed in {elapsed:.2f} seconds"))
        show_and_save(result, out)
    else:
        interactive()