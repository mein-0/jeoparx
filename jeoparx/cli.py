# jeoparx/cli.py
import argparse
import json
import sys
import os
from pathlib import Path
from .extractor import extract_strings
from .enc_detect import try_base64_decode, try_rot
from .xor_crack import break_repeating_key_xor

# ANSI color helpers (works in most terminals)
CSI = "\033["
RESET = CSI + "0m"
BOLD = CSI + "1m"
GREEN = CSI + "32m"
CYAN = CSI + "36m"
YELLOW = CSI + "33m"
RED = CSI + "31m"


BANNER = r"""
       _                            _  __
      (_)__  ____  ____  ____ _____| |/ /
     / / _ \/ __ \/ __ \/ __ `/ ___/   / 
    / /  __/ /_/ / /_/ / /_/ / /  /   |  
 __/ /\___/\____/ .___/\__,_/_/  /_/|_|  
/___/          /_/                       

jeoparX — Jeopardy CTF quick extractor & xor cracker
"""

USAGE_EXAMPLES = f"""
Examples:
  {BOLD}python -m jeoparx.cli extract -f sample_xor.bin{RESET}
  {BOLD}python -m jeoparx.cli crack -f sample_xor.bin --maxkey 4{RESET}
  {BOLD}python -m jeoparx.cli crack --url https://example.com/payload.bin{RESET}
  {BOLD}python -m jeoparx.cli extract -f sample_xor.bin --json{RESET}
"""

def print_banner():
    # print main banner in cyan, then the author line in red
    print(CYAN + BANNER + RESET)
    print(RED + "						by me1n" + RESET)
    print(" ")
    print(YELLOW + "Simple: extract strings, detect encodings, try xor cracking." + RESET)
    print()

def fetch_url_to_temp(url: str) -> str:
    """
    Try to download URL into a temp file and return its path.
    This uses requests if available; otherwise instruct the user.
    """
    try:
        import requests
    except Exception:
        raise RuntimeError("To use --url you need the 'requests' package (pip install requests)")

    resp = requests.get(url, timeout=15)
    resp.raise_for_status()
    tmp_name = "jeoparx_tmp_" + os.path.basename(url).split("?")[0]
    tmp_path = Path(".") / tmp_name
    tmp_path.write_bytes(resp.content)
    return str(tmp_path)

def cmd_extract(args):
    if getattr(args, "url", None):
        try:
            args.file = fetch_url_to_temp(args.url)
        except Exception as e:
            print(f"{BOLD}Error fetching URL:{RESET} {e}", file=sys.stderr)
            return
    if not args.file:
        print("No input file provided. Use -f/--file or --url.", file=sys.stderr)
        return
    data = Path(args.file).read_bytes()
    strings = extract_strings(data, min_len=args.minlen)
    if args.json:
        out = {"file": args.file, "strings": []}
        for s in strings:
            item = {"raw": s}
            bdec = try_base64_decode(s)
            if bdec:
                item["base64_decoded_preview"] = bdec
            rots = try_rot(s)
            item["rot_preview_first"] = [r for r, v in rots[:3]]
            out["strings"].append(item)
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"{GREEN}[+] found {len(strings)} strings{RESET}")
        for s in strings:
            print("-" * 40)
            print(s)

def cmd_crack(args):
    if getattr(args, "url", None):
        try:
            args.file = fetch_url_to_temp(args.url)
        except Exception as e:
            print(f"{BOLD}Error fetching URL:{RESET} {e}", file=sys.stderr)
            return
    if not args.file:
        print("No input file provided. Use -f/--file or --url.", file=sys.stderr)
        return

    data = Path(args.file).read_bytes()
    strings = extract_strings(data, min_len=args.minlen)
    findings = []
    for s in strings:
        cipher = s.encode('latin-1')
        # user options for crack
        maxk = args.maxkey
        topn = args.top
        cands = break_repeating_key_xor(cipher, min_k=1, max_k=maxk, top=topn)
        if cands:
            findings.append({
                "string": s,
                "candidates": [
                    {
                        "key": k.decode('latin-1', errors='replace'),
                        "hex": k.hex(),
                        "preview": p[:200]
                    } for k, sc, p in cands
                ]
            })
    if args.json:
        print(json.dumps(findings, indent=2, ensure_ascii=False))
    else:
        if not findings:
            print(YELLOW + "[!] No candidates found." + RESET)
        for f in findings:
            print(CYAN + "STRING:" + RESET, f["string"])
            for c in f["candidates"]:
                print("  key:", BOLD + c["key"] + RESET, "hex:", c["hex"])
                print("   preview:", c["preview"])

def build_parser():
    parser = argparse.ArgumentParser(prog="jeoparx", description="jeoparX — quick Jeopardy CTF extractor & xor cracker",
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=USAGE_EXAMPLES)
    parser.add_argument("--no-banner", action="store_true", help="Do not print the startup banner")
    sub = parser.add_subparsers(dest="cmd")

    ex = sub.add_parser("extract", help="Extract printable strings and show simple decodes")
    ex.add_argument("-f", "--file", help="Input file to extract strings from")
    ex.add_argument("--url", help="HTTP(S) URL to download and analyze (requires 'requests')")
    ex.add_argument("--minlen", type=int, default=4, help="Minimum string length to extract")
    ex.add_argument("--json", action="store_true", help="Output JSON")
    ex.set_defaults(func=cmd_extract)

    cr = sub.add_parser("crack", help="Try repeating-key xor (Vigenere) cracking on extracted strings")
    cr.add_argument("-f", "--file", help="Input file to analyze")
    cr.add_argument("--url", help="HTTP(S) URL to download and analyze (requires 'requests')")
    cr.add_argument("--minlen", type=int, default=4, help="Minimum string length to extract")
    cr.add_argument("--maxkey", type=int, default=6, help="Maximum key size to try for heuristics/bruteforce")
    cr.add_argument("--top", type=int, default=3, help="Show top N candidates per string")
    cr.add_argument("--json", action="store_true", help="Output JSON")
    cr.set_defaults(func=cmd_crack)

    return parser

def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.no_banner:
        print_banner()
    if not hasattr(args, "func"):
        parser.print_help()
        return
    try:
        args.func(args)
    except RuntimeError as e:
        print(f"{BOLD}Runtime error:{RESET} {e}", file=sys.stderr)

if __name__ == "__main__":
    main()
