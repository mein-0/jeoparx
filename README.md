# jeoparX — small Jeopardy CTF deobfuscator

Quick usage:
- create venv: `python3 -m venv .venv && source .venv/bin/activate`
- run sample generator: `python -m jeoparx.sample_gen`
- extract strings: `python -m jeoparx.cli extract -f sample_xor.bin`
- crack: `python -m jeoparx.cli crack -f sample_xor.bin`

Tests:
- `pip install pytest`
- `pytest -q`

Small Jeopardy-style CTF helper: string extraction + encoding detectors + repeating-key XOR cracker.

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt   # optional: pyfiglet, requests
pytest -q
python -m jeoparx.sample_gen
python -m jeoparx.cli extract -f sample_xor.bin
python -m jeoparx.cli crack -f sample_xor.bin
