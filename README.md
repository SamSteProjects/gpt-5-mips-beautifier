# GPT-5 MIPS Beautifier for Ghidra

PlayStation-era code is tough to read with compiler artefacts like `FUN_8001a55c`, anonymous locals, and missing summaries. This tool runs **outside** of Ghidra, connects through [`ghidra_bridge`](https://github.com/justfoxing/ghidra_bridge), and continuously beautifies the live decompiler view using GPT‑5. Each function is decompiled, sent to OpenAI with a PSExe-aware prompt and strict JSON schema, then function names, variables, and summary comments are written back into your open Ghidra project.

## Headline Features
- **Live updates** – external controller pushes renames straight into the running Ghidra GUI.
- **Schema validation** – every model response is checked before anything is applied.
- **Cross-reference sweeps** – optionally process direct callers so related functions get renamed together.
- **Dry runs & logging** – review JSON output before applying, or keep an append-only log of every batch.
- **Replay support** – reapply entire logs later (no GPT calls) in case the Ghidra session wasn’t saved.

---

## Requirements
| Component | Notes |
| --- | --- |
| Python 3.10+ | Works from Windows PowerShell or WSL; instructions cover both. |
| Ghidra 10+ | Needs a running project and the `ghidra_bridge` server script. |
| OpenAI API key | Export `OPENAI_API_KEY` with access to `gpt-5` (or your chosen model). |
| Packages | Install with `pip install -r requirements.txt`. |

The repository layout looks like this:
```
gpt5-mips-beautifier/
├── beautifier/
│   ├── apply_labels.py      # Renames, variable edits, comments
│   ├── bridge_setup.py      # ghidra_bridge connection manager
│   ├── decompiler_utils.py  # Function iteration + DecompInterface wrapper
│   ├── gpt_beautifier.py    # Prompting, validation, retry logic
│   ├── replay.py            # Reapply recorded batches without GPT
│   └── result_store.py      # JSONL recorder for every response
├── requirements.txt
└── schemas/
    └── beautifier_response.schema.json
```

---

## Setup Guide

### 1. Install ghidra_bridge for Ghidra (Windows side)
```powershell
py -m pip install --upgrade pip
py -m pip install ghidra-bridge

py - <<'PS'
import pathlib, ghidra_bridge
print(pathlib.Path(ghidra_bridge.__file__).with_name("ghidra_scripts"))
PS
```
Copy the printed folder path – it contains `ghidra_bridge_server.py` and helpers. In Ghidra’s **Window → Script Manager**:
1. Click the folder-with-plus icon (“Manage Script Directories…”).
2. Add the `ghidra_scripts` folder, and (optionally) the parent `site-packages` directory so `jfx_bridge` resolves.
3. Save `ghidra_bridge_server.py` into a writable directory (e.g. `C:\Users\<you>\ghidra_scripts`) if you plan to edit it.

At the bottom of the script, ensure the server binds to all interfaces:
```python
if __name__ == "__main__":
    GhidraBridgeServer.run_server(
        server_host="0.0.0.0",
        server_port=18001,
        response_timeout=bridge.DEFAULT_RESPONSE_TIMEOUT,
        background=False,
    )
```
Run the script (green triangle). The console should stay open reporting `listening on 0.0.0.0:18001`.

### 2. Create / reuse the Python environment
```bash
cd /mnt/c/Users/<you>/OneDrive/Desktop/Legaia2.0/Data/gpt5-mips-beautifier
python3 -m venv .venv
source .venv/bin/activate              # or .\.venv\Scripts\activate on Windows
pip install --upgrade pip
pip install -r requirements.txt
export OPENAI_API_KEY="sk-..."         # set once per shell (or add to .bashrc)
```

### 3. Find the Windows host IP from WSL (if applicable)
```bash
WINDOWS_HOST=$(powershell.exe -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -like 'vEthernet*'} | Select-Object -First 1 -ExpandProperty IPAddress)" | tr -d '\r')
echo "$WINDOWS_HOST"
```
If `WINDOWS_HOST` is empty, read the table manually and assign the `172.x.x.x` value:
```bash
WINDOWS_HOST=172.26.112.1   # example
```

---

## Common Workflows

### Beautify a handful of functions
```bash
python -m beautifier.main \
  --host "$WINDOWS_HOST" \
  --port 18001 \
  --start 0x8001A55C \
  --limit 5 \
  --dry-run \
  --verbose \
  --results-log logs/psexe.jsonl
```
- `--dry-run` prints the suggested JSON but won’t modify Ghidra. Drop the flag to apply changes.
- Logs append to `logs/psexe.jsonl`, creating a permanent record you can replay later.

### Sweep callers (cross-references) together
```bash
python -m beautifier.main \
  --host "$WINDOWS_HOST" \
  --port 18001 \
  --start 0x80026B4C \
  --limit 1 \
  --include-xrefs \
  --xref-limit 5 \
  --results-log logs/batch.jsonl
```
The root function and its direct callers are processed in the same run, keeping naming context consistent.

### Reapply a saved batch (no GPT usage)
```bash
python -m beautifier.main \
  --host "$WINDOWS_HOST" \
  --port 18001 \
  --replay logs/batch.jsonl \
  --verbose
```
Useful if Ghidra undo or a crash wiped your edits – the tool walks the JSONL file, finds each function by address, and reapplies the stored names/variables/comments.

---

## Command Reference

| Option | Description |
| --- | --- |
| `--start <hex>` | First function entry point (default: first in program). |
| `--limit <N>` | Number of root functions to process. |
| `--model <name>` | OpenAI model (`gpt-5` by default). |
| `--temperature <float>` | Sampling temperature; omit for API default. |
| `--max-retries <N>` | Attempts to coerce schema-valid output (default 3). |
| `--dry-run` | Don’t modify Ghidra; log results only. |
| `--verbose` | Enable debug logging. |
| `--include-xrefs` | Add direct callers for each root function. |
| `--xref-limit <N>` | Limit the number of callers fetched per root (default all). |
| `--results-log <file>` | Append every GPT response (dry-run or not) to a JSONL file. |
| `--replay <file>` | Reapply a JSONL log (skips GPT calls; ignores other flags). |

Each JSONL entry stores:
```json
{
  "timestamp": "2025-10-15T20:33:07.900000+00:00",
  "function_address": "0x8001A55C",
  "function_name": "FUN_8001a55c",
  "dry_run": false,
  "applied": true,
  "prompt": "<full prompt text>",
  "payload": {
    "new_function_name": "ps1_lzss_decompress",
    "summary_comment": "...",
    "variables": [...]
  }
}
```
The `payload` conforms to `schemas/beautifier_response.schema.json`.

---

## Troubleshooting Tips
| Symptom | Likely Cause & Fix |
| --- | --- |
| `ConnectionRefusedError` | Bridge server not running, bound to localhost, or Windows firewall blocking port 18001. Rerun `ghidra_bridge_server.py` and verify `netstat -ano | findstr 18001`. |
| `getCurrentProgram` is `None` | No binary opened in Ghidra. Load your PSExe first. |
| Schema validation failures | The model occasionally returns extra text. Increase `--max-retries` or inspect the JSON in the log file and refine the prompt. |
| Missing imports (`jfx_bridge`) | Ensure you added both the `ghidra_scripts` folder and its parent `site-packages` to Ghidra’s script directories, or copy the helper modules into a writable script folder. |
| Rate limits / long calls | Use `--limit` to chunk work or rely on replay after a dry run. The controller already backs off exponentially between retries. |

---

## Contributing & License
Feel free to fork and extend. Handy ideas include adding batch filters, supporting other architectures, or tightening the JSON schema. No formal license is supplied – adapt the scaffold to your own reverse-engineering pipelines.
