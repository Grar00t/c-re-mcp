/* c-re-mcp v0.2.0: clean-room C11 stdio MCP server (newline-delimited JSON-RPC).
 * - Static PE32/PE32+ parsing, address conversion, and Shannon entropy (never executes input).
 * - ELF inspection, hardening/deps, and bounded disassembly via fork+execvp (no shell).
 * - Retained evidence paging (ev_1, ev_2, ...) for compact LLM context usage.
 * MIT License. */
#define _POSIX_C_SOURCE 200809L
#include "pe.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    VAL_MAX = 4096,
    ID_MAX = 256,
    DEPTH_MAX = 32,
    PATH_CAP = 4096,
    EV_SLOTS = 16,
    EV_BUF_MAX = 512 * 1024,
    PREVIEW_MAX = 12288,
    PE_FILE_MAX = 64 * 1024 * 1024,
    PE_ARENA_BYTES = 32 * 1024 * 1024,
    STR_SCAN_MAX = 64 * 1024 * 1024
};

/* ---- minimal JSON reader ---- */
static const char *ws(const char *p) {
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    return p;
}

static const char *skip_string(const char *p) {
    for (p++; *p != '\0' && *p != '"'; p++) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
        }
    }
    return *p == '"' ? p + 1 : NULL;
}

static const char *skip_value(const char *p, int depth) {
    if (depth > DEPTH_MAX) {
        return NULL;
    }
    p = ws(p);
    if (*p == '"') {
        return skip_string(p);
    }
    if (*p == '{' || *p == '[') {
        char close_ch = (*p == '{') ? '}' : ']';
        p = ws(p + 1);
        while (*p != '\0' && *p != close_ch) {
            if (close_ch == '}') {
                if (*p != '"' || (p = skip_string(p)) == NULL) {
                    return NULL;
                }
                p = ws(p);
                if (*p++ != ':') {
                    return NULL;
                }
            }
            p = skip_value(p, depth + 1);
            if (p == NULL) {
                return NULL;
            }
            p = ws(p);
            if (*p == ',') {
                p = ws(p + 1);
            } else if (*p != close_ch) {
                return NULL;
            }
        }
        return *p == close_ch ? p + 1 : NULL;
    }
    const char *s = p;
    while (*p != '\0' && strchr(",}] \t\r\n", *p) == NULL) {
        p++;
    }
    return p == s ? NULL : p;
}

static const char *member(const char *obj, const char *key) {
    if (obj == NULL) {
        return NULL;
    }
    const char *p = ws(obj);
    if (*p != '{') {
        return NULL;
    }
    p = ws(p + 1);
    size_t klen = strlen(key);
    while (*p == '"') {
        const char *k = p + 1;
        const char *e = skip_string(p);
        if (e == NULL) {
            return NULL;
        }
        int hit = ((size_t)(e - 1 - k) == klen) && (memcmp(k, key, klen) == 0);
        p = ws(e);
        if (*p++ != ':') {
            return NULL;
        }
        p = ws(p);
        if (hit) {
            return p;
        }
        p = skip_value(p, 0);
        if (p == NULL) {
            return NULL;
        }
        p = ws(p);
        if (*p == ',') {
            p = ws(p + 1);
        }
    }
    return NULL;
}

static int hex4(const char *p, unsigned *out) {
    unsigned v = 0u;
    for (int i = 0; i < 4; i++) {
        int c = (unsigned char)p[i];
        if (!isxdigit(c)) {
            return 0;
        }
        unsigned digit = isdigit(c) ? (unsigned)(c - '0')
                                    : (unsigned)(tolower(c) - 'a' + 10);
        v = (v << 4) | digit;
    }
    *out = v;
    return 1;
}

static int get_string(const char *p, char *out, size_t cap) {
    if (p == NULL || *p != '"' || cap == 0u) {
        return 0;
    }
    size_t n = 0u;
    for (p++; *p != '\0' && *p != '"'; p++) {
        if (n + 5u > cap) {
            return 0;
        }
        if (*p != '\\') {
            out[n++] = *p;
            continue;
        }
        p++;
        switch (*p) {
        case 'n': out[n++] = '\n'; break;
        case 't': out[n++] = '\t'; break;
        case 'r': out[n++] = '\r'; break;
        case 'b': case 'f': out[n++] = ' '; break;
        case 'u': {
            unsigned c = 0u;
            unsigned lo = 0u;
            if (!hex4(p + 1, &c)) {
                return 0;
            }
            p += 4;
            if (c >= 0xD800u && c < 0xDC00u) {
                if (p[1] != '\\' || p[2] != 'u' || !hex4(p + 3, &lo) ||
                    lo < 0xDC00u || lo > 0xDFFFu) {
                    return 0;
                }
                c = 0x10000u + ((c - 0xD800u) << 10) + (lo - 0xDC00u);
                p += 6;
            }
            if (c == 0u) {
                return 0;
            }
            if (c < 0x80u) {
                out[n++] = (char)c;
            } else if (c < 0x800u) {
                out[n++] = (char)(0xC0u | (c >> 6));
                out[n++] = (char)(0x80u | (c & 63u));
            } else if (c < 0x10000u) {
                out[n++] = (char)(0xE0u | (c >> 12));
                out[n++] = (char)(0x80u | ((c >> 6) & 63u));
                out[n++] = (char)(0x80u | (c & 63u));
            } else {
                out[n++] = (char)(0xF0u | (c >> 18));
                out[n++] = (char)(0x80u | ((c >> 12) & 63u));
                out[n++] = (char)(0x80u | ((c >> 6) & 63u));
                out[n++] = (char)(0x80u | (c & 63u));
            }
            break;
        }
        case '\0':
            return 0;
        default:
            out[n++] = *p;
            break;
        }
    }
    out[n] = '\0';
    return *p == '"';
}

static int get_u64(const char *p, uint64_t *out) {
    if (p == NULL) {
        return 0;
    }
    p = ws(p);
    if (!isdigit((unsigned char)*p)) {
        return 0;
    }
    uint64_t v = 0u;
    while (isdigit((unsigned char)*p)) {
        uint64_t d = (uint64_t)(unsigned char)(*p - '0');
        if (v > (UINT64_MAX - d) / 10u) {
            return 0;
        }
        v = v * 10u + d;
        p++;
    }
    *out = v;
    return 1;
}

static int parse_hex_u64(const char *s, uint64_t *out) {
    if (s == NULL || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') || s[2] == '\0') {
        return 0;
    }
    uint64_t v = 0u;
    for (size_t i = 2u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isxdigit((int)c)) {
            return 0;
        }
        uint64_t d = isdigit((int)c) ? (uint64_t)(c - '0')
                                     : (uint64_t)(tolower((int)c) - 'a' + 10);
        if (v > (UINT64_MAX >> 4)) {
            return 0;
        }
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static void put_escaped(const char *s) {
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            printf("\\%c", (int)c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c < 0x20u) {
            printf("\\u%04x", (unsigned)c);
        } else {
            putchar((int)c);
        }
    }
}

/* ---- bounded output buffer + retained evidence ring ---- */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int truncated;
} OutBuf;

static void out_append_mem(OutBuf *o, const char *src, size_t n) {
    if (o->len + 1u >= o->cap) {
        o->truncated = 1;
        return;
    }
    size_t avail = o->cap - 1u - o->len;
    if (n > avail) {
        n = avail;
        o->truncated = 1;
    }
    memcpy(o->buf + o->len, src, n);
    o->len += n;
    o->buf[o->len] = '\0';
}

static void out_appendf(OutBuf *o, const char *fmt, ...) {
    if (o->len + 1u >= o->cap) {
        o->truncated = 1;
        return;
    }
    size_t avail = o->cap - o->len;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(o->buf + o->len, avail, fmt, ap);
    va_end(ap);
    if (n < 0) {
        o->truncated = 1;
        return;
    }
    size_t un = (size_t)n;
    if (un >= avail) {
        o->len = o->cap - 1u;
        o->truncated = 1;
    } else {
        o->len += un;
    }
}

typedef struct {
    uint64_t id;
    char *data;
    size_t len;
    int truncated;
} Evidence;

static Evidence g_ev[EV_SLOTS];
static uint64_t g_next_ev_id = 1u;

static uint64_t ev_store(const OutBuf *o) {
    uint64_t id = g_next_ev_id++;
    Evidence *slot = &g_ev[(size_t)((id - 1u) % EV_SLOTS)];
    free(slot->data);
    slot->data = NULL;
    slot->len = 0u;
    slot->id = 0u;
    slot->truncated = 0;

    char *copy = (char *)malloc(o->len + 1u);
    if (copy == NULL) {
        return 0u;
    }
    memcpy(copy, o->buf, o->len + 1u);
    slot->id = id;
    slot->data = copy;
    slot->len = o->len;
    slot->truncated = o->truncated;
    return id;
}

static const Evidence *ev_find(const char *ev_id_str) {
    if (strncmp(ev_id_str, "ev_", 3u) != 0 || !isdigit((unsigned char)ev_id_str[3])) {
        return NULL;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(ev_id_str + 3, &endp, 10);
    if (errno != 0 || endp == ev_id_str + 3 || *endp != '\0' || parsed == 0ULL) {
        return NULL;
    }
    uint64_t id = (uint64_t)parsed;
    const Evidence *slot = &g_ev[(size_t)((id - 1u) % EV_SLOTS)];
    return (slot->id == id && slot->data != NULL) ? slot : NULL;
}

static void ev_free_all(void) {
    for (size_t i = 0u; i < EV_SLOTS; i++) {
        free(g_ev[i].data);
        g_ev[i].data = NULL;
    }
}

static const char *build_preview(const OutBuf *full, char *preview, size_t preview_cap,
                                 uint64_t max_lines) {
    uint64_t ev_id = ev_store(full);
    OutBuf p = { preview, 0u, preview_cap, 0 };
    preview[0] = '\0';
    if (ev_id != 0u) {
        out_appendf(&p, "[evidence_id=ev_%" PRIu64 " total_bytes=%zu truncated=%d]\n",
                    ev_id, full->len, full->truncated);
    } else {
        out_appendf(&p, "[evidence_id=none total_bytes=%zu truncated=%d]\n",
                    full->len, full->truncated);
    }

    size_t pos = 0u;
    uint64_t lines = 0u;
    while (pos < full->len && p.truncated == 0) {
        const char *nl = (const char *)memchr(full->buf + pos, '\n', full->len - pos);
        size_t chunk = (nl != NULL) ? (size_t)(nl - (full->buf + pos)) + 1u : (full->len - pos);
        out_append_mem(&p, full->buf + pos, chunk);
        pos += chunk;
        lines++;
        if (max_lines > 0u && lines >= max_lines) {
            break;
        }
    }
    if (pos < full->len) {
        out_appendf(&p, "\n[preview stopped at byte %zu/%zu; use evidence_read]",
                    pos, full->len);
    }
    return preview;
}

/* ---- safe subprocess capture (no shell) ---- */
static int run_cmd_append(char *const argv[], OutBuf *o) {
    int pfd[2];
    if (pipe(pfd) != 0) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0 || dup2(pfd[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    char tmp[4096];
    for (;;) {
        ssize_t n = read(pfd[0], tmp, sizeof tmp);
        if (n > 0) {
            out_append_mem(o, tmp, (size_t)n);
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* ---- shared PE loader ---- */
static int load_pe_file(const char *path, uint8_t **raw_out, size_t *fsize_out,
                        unsigned char **arena_out, PeImage *img, const char **err_out) {
    *raw_out = NULL;
    *arena_out = NULL;
    *fsize_out = 0u;
    *err_out = "unknown PE error";

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        *err_out = "could not open PE file";
        return -1;
    }
    uint8_t *raw = (uint8_t *)malloc((size_t)PE_FILE_MAX + 1u);
    unsigned char *arena_mem = (unsigned char *)malloc((size_t)PE_ARENA_BYTES);
    if (raw == NULL || arena_mem == NULL) {
        free(raw);
        free(arena_mem);
        fclose(f);
        *err_out = "out of memory";
        return -1;
    }
    size_t fsize = fread(raw, 1u, (size_t)PE_FILE_MAX + 1u, f);
    int io_err = ferror(f);
    fclose(f);
    if (io_err != 0 || fsize > (size_t)PE_FILE_MAX) {
        free(raw);
        free(arena_mem);
        *err_out = io_err != 0 ? "read error" : "file exceeds 64 MiB limit";
        return -1;
    }

    PeArena arena = { arena_mem, (size_t)PE_ARENA_BYTES, 0u };
    const char *pe_err = NULL;
    if (pe_parse(raw, fsize, &arena, img, &pe_err) != PE_OK) {
        free(raw);
        free(arena_mem);
        *err_out = pe_err != NULL ? pe_err : "pe_parse failed";
        return -1;
    }
    *raw_out = raw;
    *fsize_out = fsize;
    *arena_out = arena_mem;
    return 0;
}

static double shannon_entropy(const uint8_t *buf, size_t len) {
    if (len == 0u) {
        return 0.0;
    }
    uint64_t counts[256];
    memset(counts, 0, sizeof counts);
    for (size_t i = 0u; i < len; i++) {
        counts[buf[i]]++;
    }
    double denom = (double)len;
    double h = 0.0;
    for (size_t b = 0u; b < 256u; b++) {
        if (counts[b] != 0u) {
            double p = (double)counts[b] / denom;
            h -= p * log2(p);
        }
    }
    return h < 0.0 ? 0.0 : h;
}

/* ---- tool implementations ---- */
static const char *tool_pe_summary(const char *args, OutBuf *full,
                                   char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0') {
        return "pe_summary requires non-empty path";
    }
    uint64_t max_items = 80u;
    (void)get_u64(member(args, "max_items"), &max_items);
    if (max_items == 0u || max_items > 2000u) {
        max_items = 80u;
    }

    uint8_t *raw = NULL;
    size_t fsize = 0u;
    unsigned char *arena_mem = NULL;
    PeImage img;
    const char *pe_err = NULL;
    if (load_pe_file(path, &raw, &fsize, &arena_mem, &img, &pe_err) != 0) {
        return pe_err;
    }
    free(raw);
    (void)fsize;

    out_appendf(full,
                "format=%s machine=0x%04" PRIx16 " subsystem=%" PRIu16
                " characteristics=0x%04" PRIx16 "\n"
                "image_base=0x%" PRIx64 " entry_rva=0x%" PRIx32
                " image_size=0x%" PRIx32 " align=0x%" PRIx32 "/0x%" PRIx32
                " relocs=%zu\n"
                "sections=%zu\n",
                img.is_64 ? "PE32+" : "PE32", img.machine, img.subsystem,
                img.characteristics, img.image_base, img.entry_rva,
                img.image_size, img.section_alignment, img.file_alignment,
                img.relocation_count, img.section_count);
    for (size_t i = 0u; i < img.section_count; i++) {
        const PeSection *sec = &img.sections[i];
        out_appendf(full,
                    "  %-8s rva=0x%08" PRIx32 " vsize=0x%08" PRIx32
                    " raw=0x%08" PRIx32 " off=0x%08" PRIx32 " flags=0x%08" PRIx32 "\n",
                    sec->name, sec->rva, sec->virtual_size,
                    sec->raw_size, sec->raw_offset, sec->characteristics);
    }
    out_appendf(full, "imports=%zu\n", img.import_count);
    uint64_t shown = 0u;
    for (size_t i = 0u; i < img.import_count && !full->truncated; i++) {
        const PeImport *imp = &img.imports[i];
        out_appendf(full, "  [%s] count=%zu\n", imp->library, imp->symbol_count);
        for (size_t j = 0u; j < imp->symbol_count && !full->truncated; j++) {
            const PeSymbol *sym = &imp->symbols[j];
            if (sym->name != NULL) {
                out_appendf(full, "    %s (hint=%" PRIu16 ")\n", sym->name, sym->hint);
            } else {
                out_appendf(full, "    #%" PRIu16 "\n", sym->ordinal);
            }
            shown++;
            if (shown >= max_items * 8u) {
                out_appendf(full, "    ... capped\n");
                i = img.import_count;
                break;
            }
        }
    }
    free(arena_mem);
    *is_error = 0;
    return build_preview(full, preview, preview_cap, max_items + 20u);
}

static const char *tool_pe_addr_to_offset(const char *args, OutBuf *full,
                                          char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    static char addr_s[32];
    static char mode[16];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0' ||
        !get_string(member(args, "addr"), addr_s, sizeof addr_s)) {
        return "pe_addr_to_offset requires path and addr (0x...)";
    }
    uint64_t val = 0u;
    if (!parse_hex_u64(addr_s, &val)) {
        return "addr must be a 0x-prefixed hex integer";
    }
    if (!get_string(member(args, "mode"), mode, sizeof mode) || mode[0] == '\0') {
        strcpy(mode, "rva");
    }
    int is_va = (strcmp(mode, "va") == 0);
    int is_rva = (strcmp(mode, "rva") == 0);
    int is_off = (strcmp(mode, "offset") == 0);
    if (!is_va && !is_rva && !is_off) {
        return "mode must be rva, va, or offset";
    }

    uint8_t *raw = NULL;
    size_t fsize = 0u;
    unsigned char *arena_mem = NULL;
    PeImage img;
    const char *pe_err = NULL;
    if (load_pe_file(path, &raw, &fsize, &arena_mem, &img, &pe_err) != 0) {
        return pe_err;
    }
    free(raw);
    (void)fsize;

    int found = 0;
    if (is_off) {
        for (size_t i = 0u; i < img.section_count; i++) {
            const PeSection *sec = &img.sections[i];
            uint64_t start = (uint64_t)sec->raw_offset;
            uint64_t end = start + (uint64_t)sec->raw_size;
            if (val >= start && val < end) {
                uint64_t rva = (uint64_t)sec->rva + (val - start);
                if (img.image_base <= UINT64_MAX - rva) {
                    out_appendf(full,
                                "section=%s file_offset=0x%" PRIx64 " rva=0x%" PRIx64
                                " va=0x%" PRIx64 " flags=0x%08" PRIx32 "\n",
                                sec->name, val, rva, img.image_base + rva, sec->characteristics);
                } else {
                    out_appendf(full,
                                "section=%s file_offset=0x%" PRIx64 " rva=0x%" PRIx64
                                " va=overflow flags=0x%08" PRIx32 "\n",
                                sec->name, val, rva, sec->characteristics);
                }
                found = 1;
                break;
            }
        }
        if (!found) {
            out_appendf(full, "file_offset=0x%" PRIx64 " not mapped to any raw section\n", val);
        }
    } else {
        if (is_va) {
            if (val < img.image_base) {
                free(arena_mem);
                return "VA is below image_base";
            }
            val -= img.image_base;
        }
        if (val > (uint64_t)UINT32_MAX) {
            free(arena_mem);
            return "RVA exceeds 32-bit range";
        }
        for (size_t i = 0u; i < img.section_count; i++) {
            const PeSection *sec = &img.sections[i];
            uint64_t rstart = (uint64_t)sec->rva;
            uint64_t rend_raw = rstart + (uint64_t)sec->raw_size;
            uint64_t rend_virt = rstart + (uint64_t)sec->virtual_size;
            if (val >= rstart && val < rend_raw) {
                uint64_t foff = (uint64_t)sec->raw_offset + (val - rstart);
                if (img.image_base <= UINT64_MAX - val) {
                    out_appendf(full,
                                "section=%s rva=0x%" PRIx64 " va=0x%" PRIx64
                                " file_offset=0x%" PRIx64 " flags=0x%08" PRIx32 "\n",
                                sec->name, val, img.image_base + val, foff, sec->characteristics);
                } else {
                    out_appendf(full,
                                "section=%s rva=0x%" PRIx64 " va=overflow"
                                " file_offset=0x%" PRIx64 " flags=0x%08" PRIx32 "\n",
                                sec->name, val, foff, sec->characteristics);
                }
                found = 1;
                break;
            }
            if (val >= rend_raw && val < rend_virt) {
                out_appendf(full,
                            "section=%s rva=0x%" PRIx64 " file_offset=none(virtual_only)\n",
                            sec->name, val);
                found = 1;
                break;
            }
        }
        if (!found) {
            out_appendf(full, "rva=0x%" PRIx64 " not mapped to any section\n", val);
        }
    }
    free(arena_mem);
    *is_error = 0;
    return build_preview(full, preview, preview_cap, 20u);
}

static const char *tool_pe_entropy(const char *args, OutBuf *full,
                                   char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0') {
        return "pe_entropy requires non-empty path";
    }
    uint8_t *raw = NULL;
    size_t fsize = 0u;
    unsigned char *arena_mem = NULL;
    PeImage img;
    const char *pe_err = NULL;
    if (load_pe_file(path, &raw, &fsize, &arena_mem, &img, &pe_err) != 0) {
        return pe_err;
    }

    double total_h = shannon_entropy(raw, fsize);
    out_appendf(full, "file_bytes=%zu file_entropy=%.4f flag=%s\nsections=%zu\n",
                fsize, total_h, total_h >= 7.2 ? "HIGH" : "normal", img.section_count);
    for (size_t i = 0u; i < img.section_count; i++) {
        const PeSection *sec = &img.sections[i];
        if ((uint64_t)sec->raw_offset > (uint64_t)fsize ||
            (uint64_t)sec->raw_size > (uint64_t)fsize - (uint64_t)sec->raw_offset) {
            out_appendf(full, "  %-8s raw=0x%08" PRIx32 " off=0x%08" PRIx32 " out_of_bounds\n",
                        sec->name, sec->raw_size, sec->raw_offset);
            continue;
        }
        double sh = shannon_entropy(raw + sec->raw_offset, (size_t)sec->raw_size);
        out_appendf(full, "  %-8s raw=0x%08" PRIx32 " off=0x%08" PRIx32 " entropy=%.4f flag=%s\n",
                    sec->name, sec->raw_size, sec->raw_offset, sh, sh >= 7.2 ? "HIGH" : "normal");
    }
    free(raw);
    free(arena_mem);
    *is_error = 0;
    return build_preview(full, preview, preview_cap, 120u);
}

static const char *tool_elf_summary(const char *args, OutBuf *full,
                                    char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0') {
        return "elf_summary requires non-empty path";
    }
    if (access(path, R_OK) != 0) {
        return "file not readable";
    }
    out_appendf(full, "== readelf -h -S ==\n");
    char *argv_re[] = { "readelf", "-h", "-S", "--", path, NULL };
    int rc_re = run_cmd_append(argv_re, full);
    out_appendf(full, "\n== nm -u ==\n");
    char *argv_u[] = { "nm", "-u", "--", path, NULL };
    (void)run_cmd_append(argv_u, full);
    out_appendf(full, "\n== nm --defined-only -g ==\n");
    char *argv_g[] = { "nm", "--defined-only", "-g", "--", path, NULL };
    (void)run_cmd_append(argv_g, full);

    *is_error = (rc_re != 0) ? 1 : 0;
    return build_preview(full, preview, preview_cap, 120u);
}

static const char *tool_elf_hardening(const char *args, OutBuf *full,
                                      char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0') {
        return "elf_hardening requires non-empty path";
    }
    if (access(path, R_OK) != 0) {
        return "file not readable";
    }
    out_appendf(full, "== readelf -d -l -W ==\n");
    char *argv[] = { "readelf", "-d", "-l", "-W", "--", path, NULL };
    int rc = run_cmd_append(argv, full);
    *is_error = (rc != 0) ? 1 : 0;
    return build_preview(full, preview, preview_cap, 120u);
}

static const char *tool_disasm_slice(const char *args, OutBuf *full,
                                     char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    static char start_s[32];
    static char stop_s[32];
    static char start_arg[64];
    static char stop_arg[64];

    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0' ||
        !get_string(member(args, "start"), start_s, sizeof start_s) ||
        !get_string(member(args, "stop"), stop_s, sizeof stop_s)) {
        return "disasm_slice requires path, start (0x...), stop (0x...)";
    }
    uint64_t dummy = 0u;
    if (!parse_hex_u64(start_s, &dummy) || !parse_hex_u64(stop_s, &dummy)) {
        return "start and stop must be 0x-prefixed hex addresses";
    }
    uint64_t max_lines = 120u;
    (void)get_u64(member(args, "max_lines"), &max_lines);
    if (max_lines == 0u || max_lines > 400u) {
        max_lines = 120u;
    }
    snprintf(start_arg, sizeof start_arg, "--start-address=%s", start_s);
    snprintf(stop_arg, sizeof stop_arg, "--stop-address=%s", stop_s);

    char *argv[] = { "objdump", "-d", "-M", "intel", start_arg, stop_arg, "--", path, NULL };
    int rc = run_cmd_append(argv, full);
    *is_error = (rc != 0) ? 1 : 0;
    return build_preview(full, preview, preview_cap, max_lines);
}

static const char *tool_strings_search(const char *args, OutBuf *full,
                                       char *preview, size_t preview_cap, int *is_error) {
    static char path[PATH_CAP];
    static char needle[VAL_MAX];
    if (!get_string(member(args, "path"), path, sizeof path) || path[0] == '\0' ||
        !get_string(member(args, "needle"), needle, sizeof needle)) {
        return "strings_search requires path and needle";
    }
    uint64_t max_hits = 80u;
    (void)get_u64(member(args, "max_hits"), &max_hits);
    if (max_hits == 0u || max_hits > 1000u) {
        max_hits = 80u;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return "could not open file";
    }
    unsigned char chunk[8192];
    char tok[512];
    size_t tok_len = 0u;
    uint64_t tok_start = 0u;
    uint64_t total = 0u;
    uint64_t hits = 0u;

    while (total < (uint64_t)STR_SCAN_MAX && hits < max_hits && !full->truncated) {
        size_t want = sizeof chunk;
        if ((uint64_t)STR_SCAN_MAX - total < want) {
            want = (size_t)((uint64_t)STR_SCAN_MAX - total);
        }
        size_t n = fread(chunk, 1u, want, f);
        if (n == 0u) {
            break;
        }
        for (size_t i = 0u; i < n && hits < max_hits && !full->truncated; i++) {
            unsigned char ch = chunk[i];
            if (ch >= 0x20u && ch <= 0x7Eu) {
                if (tok_len == 0u) {
                    tok_start = total + (uint64_t)i;
                }
                tok[tok_len++] = (char)ch;
                if (tok_len == sizeof tok - 1u) {
                    tok[tok_len] = '\0';
                    if (needle[0] == '\0' || strstr(tok, needle) != NULL) {
                        out_appendf(full, "0x%" PRIx64 ": %s\n", tok_start, tok);
                        hits++;
                    }
                    tok_len = 0u;
                }
            } else if (tok_len >= 4u) {
                tok[tok_len] = '\0';
                if (needle[0] == '\0' || strstr(tok, needle) != NULL) {
                    out_appendf(full, "0x%" PRIx64 ": %s\n", tok_start, tok);
                    hits++;
                }
                tok_len = 0u;
            } else {
                tok_len = 0u;
            }
        }
        total += (uint64_t)n;
    }
    if (tok_len >= 4u && hits < max_hits && !full->truncated) {
        tok[tok_len] = '\0';
        if (needle[0] == '\0' || strstr(tok, needle) != NULL) {
            out_appendf(full, "0x%" PRIx64 ": %s\n", tok_start, tok);
            hits++;
        }
    }
    fclose(f);
    if (hits == 0u) {
        out_appendf(full, "no matches (scanned %" PRIu64 " bytes)\n", total);
    }
    *is_error = 0;
    return build_preview(full, preview, preview_cap, max_hits);
}

static const char *tool_evidence_read(const char *args, char *preview,
                                      size_t preview_cap, int *is_error) {
    static char ev_id[64];
    if (!get_string(member(args, "evidence_id"), ev_id, sizeof ev_id)) {
        return "evidence_read requires evidence_id (e.g. ev_1)";
    }
    const Evidence *ev = ev_find(ev_id);
    if (ev == NULL) {
        return "evidence_id not found or evicted";
    }
    uint64_t offset = 0u;
    uint64_t limit = 4096u;
    (void)get_u64(member(args, "offset"), &offset);
    (void)get_u64(member(args, "limit"), &limit);
    if (limit == 0u || limit > (uint64_t)(PREVIEW_MAX - 256)) {
        limit = 4096u;
    }
    OutBuf p = { preview, 0u, preview_cap, 0 };
    preview[0] = '\0';
    if (offset >= (uint64_t)ev->len) {
        out_appendf(&p, "[evidence_id=%s offset=%" PRIu64 " >= total_bytes=%zu]",
                    ev_id, offset, ev->len);
        *is_error = 0;
        return preview;
    }
    size_t off = (size_t)offset;
    size_t take = ev->len - off;
    if (take > (size_t)limit) {
        take = (size_t)limit;
    }
    out_appendf(&p, "[evidence_id=%s offset=%zu length=%zu total_bytes=%zu]\n",
                ev_id, off, take, ev->len);
    out_append_mem(&p, ev->data + off, take);
    *is_error = 0;
    return preview;
}

static const char *run_tool(const char *name, const char *args, int *is_error) {
    static char full_mem[EV_BUF_MAX];
    static char preview[PREVIEW_MAX];
    OutBuf full = { full_mem, 0u, sizeof full_mem, 0 };
    full_mem[0] = '\0';
    *is_error = 1;

    if (strcmp(name, "pe_summary") == 0) {
        return tool_pe_summary(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "pe_addr_to_offset") == 0) {
        return tool_pe_addr_to_offset(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "pe_entropy") == 0) {
        return tool_pe_entropy(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "elf_summary") == 0) {
        return tool_elf_summary(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "elf_hardening") == 0) {
        return tool_elf_hardening(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "disasm_slice") == 0) {
        return tool_disasm_slice(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "strings_search") == 0) {
        return tool_strings_search(args, &full, preview, sizeof preview, is_error);
    }
    if (strcmp(name, "evidence_read") == 0) {
        return tool_evidence_read(args, preview, sizeof preview, is_error);
    }
    return "unknown tool";
}

#define S "{\"type\":\"string\"}"
#define I "{\"type\":\"integer\"}"
#define TOOL(n, d, props, req) "{\"name\":\"" n "\",\"description\":\"" d "\",\"inputSchema\":{\"type\":\"object\",\"properties\":{" props "},\"required\":[" req "]}}"
static const char TOOLS[] = "{\"tools\":["
    TOOL("pe_summary", "Parse PE32/PE32+ headers, sections, imports and reloc count without executing", "\"path\":" S ",\"max_items\":" I, "\"path\"") ","
    TOOL("pe_addr_to_offset", "Convert PE rva, va or file offset to matching section and addresses", "\"path\":" S ",\"addr\":" S ",\"mode\":" S, "\"path\",\"addr\"") ","
    TOOL("pe_entropy", "Compute Shannon entropy per PE section and whole file (flags >= 7.2)", "\"path\":" S, "\"path\"") ","
    TOOL("elf_summary", "Inspect ELF headers, sections, undefined and global symbols via readelf/nm", "\"path\":" S, "\"path\"") ","
    TOOL("elf_hardening", "Inspect ELF dynamic deps, program headers, RELRO and GNU_STACK", "\"path\":" S, "\"path\"") ","
    TOOL("disasm_slice", "Disassemble an address range (0x... to 0x...) using objdump -M intel", "\"path\":" S ",\"start\":" S ",\"stop\":" S ",\"max_lines\":" I, "\"path\",\"start\",\"stop\"") ","
    TOOL("strings_search", "Search printable ASCII strings with hex offsets (pure C, max 64 MiB)", "\"path\":" S ",\"needle\":" S ",\"max_hits\":" I, "\"path\",\"needle\"") ","
    TOOL("evidence_read", "Read a byte slice from a retained ev_N result returned by another tool", "\"evidence_id\":" S ",\"offset\":" I ",\"limit\":" I, "\"evidence_id\"") "]}";

int main(void) {
    char *line = NULL;
    size_t cap = 0u;
    while (getline(&line, &cap, stdin) > 0) {
        const char *idp = member(line, "id");
        const char *end = NULL;
        char method[64];
        char id[ID_MAX];
        if (!get_string(member(line, "method"), method, sizeof method)) {
            continue;
        }
        if (idp == NULL || (end = skip_value(idp, 0)) == NULL ||
            (size_t)(end - idp) >= sizeof id) {
            continue;
        }
        memcpy(id, idp, (size_t)(end - idp));
        id[end - idp] = '\0';
        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,", id);
        const char *params = member(line, "params");
        if (strcmp(method, "initialize") == 0) {
            char ver[64];
            if (!get_string(member(params, "protocolVersion"), ver, sizeof ver)) {
                strcpy(ver, "2025-06-18");
            }
            printf("\"result\":{\"protocolVersion\":\"");
            put_escaped(ver);
            printf("\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"c-re-mcp\",\"version\":\"0.2.0\"}}}\n");
        } else if (strcmp(method, "ping") == 0) {
            printf("\"result\":{}}\n");
        } else if (strcmp(method, "tools/list") == 0) {
            printf("\"result\":%s}\n", TOOLS);
        } else if (strcmp(method, "tools/call") == 0) {
            char name[64];
            int err = 1;
            const char *text = "missing tool name";
            if (get_string(member(params, "name"), name, sizeof name)) {
                text = run_tool(name, member(params, "arguments"), &err);
            }
            printf("\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"");
            put_escaped(text);
            printf("\"}],\"isError\":%s}}\n", err ? "true" : "false");
        } else {
            printf("\"error\":{\"code\":-32601,\"message\":\"method not found\"}}\n");
        }
        fflush(stdout);
    }
    free(line);
    ev_free_all();
    return 0;
}
