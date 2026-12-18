# c-re-mcp

Clean-room, zero-Node, strict C11 `stdio` MCP server for static binary inspection (PE32/PE32+, ELF, disassembly slices, ASCII strings, Shannon entropy, and retained `ev_N` evidence paging).

## Tools (8)
- `pe_summary` — parse PE32/PE32+ headers, sections, imports, and relocation count (never executes input)
- `pe_addr_to_offset` — convert PE `rva`, `va`, or raw file `offset` to matching section and addresses
- `pe_entropy` — Shannon entropy per PE section and whole file (flags `>= 7.2`)
- `elf_summary` — `readelf -h -S`, `nm -u`, and `nm --defined-only -g`
- `elf_hardening` — `readelf -d -l -W` (NEEDED libs, RELRO, GNU_STACK, segments)
- `disasm_slice` — bounded `objdump -d -M intel` slice for `0x...` hex range
- `strings_search` — pure C printable ASCII scanner with hex file offsets (max 64 MiB)
- `evidence_read` — byte-range paging over retained `ev_N` outputs

## Build & Local CI
```bash
make
make check   # ASan + UBSan + strict C11 verification
```

Local pushes run `make check` automatically via `git config core.hooksPath .githooks`.

## Scope
For authorized software analysis, interoperability, and clean-room research only.
