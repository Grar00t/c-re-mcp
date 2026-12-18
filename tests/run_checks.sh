#!/usr/bin/env bash
set -euo pipefail
BIN="${BIN:-./re-mcp}"
ELF="${ELF_SAMPLE:-$BIN}"
PE="${PE_SAMPLE:-/home/user/Projects/NATIVE/hadeed/build/compat/test_unresolved.exe}"

START_HEX=$(nm "$ELF" | awk '!f && $3=="main"{print "0x"$1; f=1}')
STOP_HEX=$(python3 -c "print(hex(int('$START_HEX', 16) + 64))")

{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"elf_summary","arguments":{"path":"'"$ELF"'"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"elf_hardening","arguments":{"path":"'"$ELF"'"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"disasm_slice","arguments":{"path":"'"$ELF"'","start":"'"$START_HEX"'","stop":"'"$STOP_HEX"'","max_lines":20}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"strings_search","arguments":{"path":"'"$ELF"'","needle":"evidence_read","max_hits":5}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"evidence_read","arguments":{"evidence_id":"ev_1","offset":0,"limit":128}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"evidence_read","arguments":{"evidence_id":"ev_999","offset":0,"limit":16}}}'
  if [ -f "$PE" ]; then
    printf '%s\n' '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"pe_summary","arguments":{"path":"'"$PE"'","max_items":20}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"pe_addr_to_offset","arguments":{"path":"'"$PE"'","addr":"0x1000","mode":"rva"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"pe_entropy","arguments":{"path":"'"$PE"'"}}}'
  fi
} | "$BIN" | PE_PRESENT="$([ -f "$PE" ] && echo 1 || echo 0)" python3 -c '
import json, os, sys
rows = {d["id"]: d for d in (json.loads(l) for l in sys.stdin)}
assert rows[1]["result"]["serverInfo"]["name"] == "c-re-mcp"
assert len(rows[2]["result"]["tools"]) == 8
for i in (3, 4, 5, 6, 7):
    assert rows[i]["result"]["isError"] is False, f"id={i} failed: {rows[i]}"
assert rows[8]["result"]["isError"] is True, "expected ev_999 error"
if os.environ["PE_PRESENT"] == "1":
    for i in (9, 10, 11):
        assert rows[i]["result"]["isError"] is False, f"id={i} failed: {rows[i]}"
    assert "file_offset=" in rows[10]["result"]["content"][0]["text"]
    assert "file_entropy=" in rows[11]["result"]["content"][0]["text"]
    print("C_RE_MCP_LOCAL_CI=PASS (8/8 tools + error guard)")
else:
    print("C_RE_MCP_LOCAL_CI=PASS (ELF tools + error guard; PE_SAMPLE absent, skipped)")
'
