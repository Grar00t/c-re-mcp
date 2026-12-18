#include "pe.h"

#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t size;
    PeArena *arena;
    PeImage *image;
    const char *error;
    PeStatus status;
} Reader;

static int fail(Reader *r, PeStatus status, const char *error)
{
    if (r->status == PE_OK) {
        r->status = status;
        r->error = error;
    }
    return 0;
}

static int have(const Reader *r, uint64_t offset, uint64_t length)
{
    return offset <= r->size && length <= r->size - offset;
}

static int read_le(Reader *r, uint64_t offset, unsigned bytes, uint64_t *out)
{
    if (!have(r, offset, bytes)) return fail(r, PE_TRUNCATED, "field past the end of the file");
    uint64_t value = 0;
    for (unsigned i = 0; i < bytes; ++i) value |= (uint64_t)r->data[offset + i] << (8u * i);
    *out = value;
    return 1;
}

static int read16(Reader *r, uint64_t offset, uint16_t *out)
{
    uint64_t v;
    if (!read_le(r, offset, 2, &v)) return 0;
    *out = (uint16_t)v;
    return 1;
}

static int read32(Reader *r, uint64_t offset, uint32_t *out)
{
    uint64_t v;
    if (!read_le(r, offset, 4, &v)) return 0;
    *out = (uint32_t)v;
    return 1;
}

static void *take(Reader *r, size_t count, size_t each)
{
    PeArena *a = r->arena;
    const size_t align = 64u;
    /* Align the address, since the caller's base may have any alignment. */
    const size_t past = (size_t)((uintptr_t)(a->base + a->used) % align);
    const size_t pad = past ? align - past : 0;
    const size_t left = a->size - a->used;
    if (pad > left || (each && count > (left - pad) / each)) {
        fail(r, PE_NO_MEMORY, "arena exhausted");
        return NULL;
    }
    const size_t start = a->used + pad;
    a->used = start + count * each;
    memset(a->base + start, 0, count * each);
    return a->base + start;
}

/* One contiguous file-backed span starting at rva. Adjacent RVA spans need
 * not be adjacent in the input file. */
static int map_span(Reader *r, uint64_t rva, uint64_t *offset, uint64_t *available)
{
    const PeImage *image = r->image;
    if (rva < image->header_size) {
        *offset = rva;
        *available = image->header_size - rva;
        return 1;
    }
    for (size_t i = 0; i < image->section_count; ++i) {
        const PeSection *s = &image->sections[i];
        /* Raw data past the virtual size is file padding, not image contents.
         * A virtual size of zero means the raw size is the section size. */
        const uint32_t backed = s->virtual_size && s->virtual_size < s->raw_size
                                    ? s->virtual_size : s->raw_size;
        if (rva < s->rva || rva - s->rva >= backed) continue;
        const uint64_t within = rva - s->rva;
        *offset = (uint64_t)s->raw_offset + within;
        *available = backed - within;
        return 1;
    }
    fail(r, PE_MALFORMED, "address outside the file backed image");
    return 0;
}

/* Existing contiguous-file callers retain their single-span contract. */
static int map_rva(Reader *r, uint64_t rva, uint64_t length, uint64_t *offset)
{
    uint64_t available;
    if (!map_span(r, rva, offset, &available)) return 0;
    if (length > available)
        return fail(r, PE_MALFORMED, "address outside the file backed image");
    if (!have(r, *offset, length))
        return fail(r, PE_TRUNCATED, "section data past the end of the file");
    return 1;
}

/* Validate complete directory/table extents without requiring one section.
 * Each iteration consumes the remaining range or a nonempty backed span. */
static int backed_range(Reader *r, uint64_t rva, uint64_t length)
{
    if (length > UINT64_MAX - rva)
        return fail(r, PE_MALFORMED, "image address range overflows");
    while (length) {
        uint64_t offset, available;
        if (!map_span(r, rva, &offset, &available)) return 0;
        const uint64_t chunk = length < available ? length : available;
        if (!have(r, offset, chunk))
            return fail(r, PE_TRUNCATED, "section data past the end of the file");
        rva += chunk;
        length -= chunk;
    }
    return 1;
}

/* Import fields and thunks may themselves straddle adjacent backed spans. */
static int read_rva_le(Reader *r, uint64_t rva, unsigned bytes, uint64_t *out)
{
    uint64_t value = 0;
    unsigned used = 0;
    if (bytes > sizeof value || bytes > UINT64_MAX - rva)
        return fail(r, PE_MALFORMED, "invalid image field range");
    while (used < bytes) {
        uint64_t offset, available, part;
        if (!map_span(r, rva + used, &offset, &available)) return 0;
        const unsigned chunk = available < bytes - used
                                   ? (unsigned)available : bytes - used;
        if (!read_le(r, offset, chunk, &part)) return 0;
        value |= part << (used * 8u);
        used += chunk;
    }
    *out = value;
    return 1;
}

static int read_rva32(Reader *r, uint64_t rva, uint32_t *out)
{
    uint64_t value;
    if (!read_rva_le(r, rva, 4u, &value)) return 0;
    *out = (uint32_t)value;
    return 1;
}

/* A zero terminated name at rva, copied into the arena. */
static const char *name_at(Reader *r, uint64_t rva)
{
    uint64_t offset;
    size_t length = 0;
    for (;; ++length) {
        if (length > PE_MAX_NAME) {
            fail(r, PE_LIMIT, "name too long");
            return NULL;
        }
        if (!map_rva(r, rva + length, 1, &offset)) return NULL;
        const uint8_t c = r->data[offset];
        if (!c) break;
        /* Printable ASCII only, so names are safe to print. */
        if (c < 0x20u || c > 0x7eu) {
            fail(r, PE_MALFORMED, "name has a non-printable byte");
            return NULL;
        }
    }
    if (!length) {
        fail(r, PE_MALFORMED, "empty name");
        return NULL;
    }
    char *copy = take(r, length + 1u, 1);
    if (!copy || !map_rva(r, rva, length, &offset)) return NULL;
    memcpy(copy, r->data + offset, length);
    return copy;
}

static int read_thunk(Reader *r, uint64_t rva, uint64_t *value)
{
    const unsigned width = r->image->is_64 ? 8u : 4u;
    return read_rva_le(r, rva, width, value);
}

static int read_library(Reader *r, uint32_t lookup_rva, PeImport *import, size_t *total)
{
    const unsigned width = r->image->is_64 ? 8u : 4u;
    const uint64_t by_ordinal = (uint64_t)1 << (width * 8u - 1u);
    size_t count = 0;
    uint64_t value;
    for (;; ++count) {
        if (!read_thunk(r, (uint64_t)lookup_rva + count * width, &value)) return 0;
        if (!value) break;
        if (*total + count >= PE_MAX_SYMBOLS) return fail(r, PE_LIMIT, "too many imports");
    }
    /* A separate lookup table does not make an unmapped address table valid.
     * Bound IAT entries are addresses, not name RVAs: validate their extent
     * and terminator without trying to interpret those addresses. */
    if (!backed_range(r, import->address_table_rva, ((uint64_t)count + 1u) * width) ||
        !read_thunk(r, (uint64_t)import->address_table_rva + count * width, &value)) return 0;
    if (value) return fail(r, PE_MALFORMED, "unterminated import address table");
    PeSymbol *symbols = take(r, count, sizeof *symbols);
    if (!symbols) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (!read_thunk(r, (uint64_t)lookup_rva + i * width, &value)) return 0;
        if (value & by_ordinal) {
            if (value & ~(by_ordinal | 0xffffu))
                return fail(r, PE_MALFORMED, "reserved bits in an ordinal import");
            symbols[i].ordinal = (uint16_t)value;
            continue;
        }
        if (value > 0x7fffffffu) return fail(r, PE_MALFORMED, "import name address too large");
        uint64_t offset;
        if (!map_rva(r, value, 2, &offset) || !read16(r, offset, &symbols[i].hint)) return 0;
        symbols[i].name = name_at(r, value + 2u);
        if (!symbols[i].name) return 0;
    }
    import->symbols = symbols;
    import->symbol_count = count;
    *total += count;
    return 1;
}

static int read_imports(Reader *r, uint32_t rva, uint32_t size)
{
    if (!rva && !size) return 1;
    if (!rva || !size) return fail(r, PE_MALFORMED, "incomplete import directory");
    if (!backed_range(r, rva, size)) return 0;
    size_t count = 0, total = 0;
    for (;; ++count) {
        const uint64_t within = (uint64_t)count * 20u;
        if (within > size || size - within < 20u)
            return fail(r, PE_MALFORMED, "unterminated import directory");
        const uint64_t at = (uint64_t)rva + within;
        uint32_t lookup, stamp, forwarder, name, address;
        if (!read_rva32(r, at, &lookup) || !read_rva32(r, at + 4u, &stamp) ||
            !read_rva32(r, at + 8u, &forwarder) ||
            !read_rva32(r, at + 12u, &name) || !read_rva32(r, at + 16u, &address)) return 0;
        if (!(lookup | stamp | forwarder | name | address)) break;
        if (!name || !address) return fail(r, PE_MALFORMED, "incomplete import descriptor");
        if (count >= PE_MAX_IMPORT_LIBRARIES) return fail(r, PE_LIMIT, "too many libraries");
    }
    PeImport *imports = take(r, count, sizeof *imports);
    if (!imports) return 0;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t at = (uint64_t)rva + i * 20u;
        uint32_t lookup, name, address;
        if (!read_rva32(r, at, &lookup) || !read_rva32(r, at + 12u, &name) ||
            !read_rva32(r, at + 16u, &address)) return 0;
        imports[i].library = name_at(r, name);
        imports[i].address_table_rva = address;
        /* Without a lookup table the address table holds the same entries. */
        if (!imports[i].library || !read_library(r, lookup ? lookup : address, &imports[i], &total))
            return 0;
    }
    r->image->imports = imports;
    r->image->import_count = count;
    return 1;
}

/* Walks the relocation blocks. With out == NULL it only counts. */
static int walk_relocations(Reader *r, uint64_t offset, uint32_t size, PeRelocation *out,
                            size_t *count)
{
    uint32_t at = 0;
    size_t n = 0;
    while (at < size) {
        uint32_t page, block;
        if (size - at < 8u) return fail(r, PE_MALFORMED, "short relocation block header");
        if (!read32(r, offset + at, &page) || !read32(r, offset + at + 4u, &block)) return 0;
        if (block < 8u || block > size - at || (block & 1u))
            return fail(r, PE_MALFORMED, "bad relocation block size");
        if (page & 0xfffu) return fail(r, PE_MALFORMED, "relocation page is not aligned");
        for (uint32_t e = 8u; e < block; e += 2u) {
            uint16_t entry;
            if (!read16(r, offset + at + e, &entry)) return 0;
            const unsigned type = entry >> 12;
            if (!type) continue;
            /* HIGHLOW patches 4 bytes, DIR64 patches 8. */
            const unsigned width = type == 3u ? 4u : type == 10u ? 8u : 0u;
            if (!width) return fail(r, PE_MALFORMED, "unsupported relocation type");
            const uint64_t target = (uint64_t)page + (entry & 0xfffu);
            if (target + width > r->image->image_size)
                return fail(r, PE_MALFORMED, "relocation outside the image");
            if (n >= PE_MAX_RELOCATIONS) return fail(r, PE_LIMIT, "too many relocations");
            if (out) {
                out[n].rva = (uint32_t)target;
                out[n].type = (uint8_t)type;
            }
            ++n;
        }
        at += block;
    }
    *count = n;
    return 1;
}

static int read_relocations(Reader *r, uint32_t rva, uint32_t size)
{
    if (!rva && !size) return 1;
    uint64_t offset;
    size_t count;
    if (!rva || !size) return fail(r, PE_MALFORMED, "incomplete relocation directory");
    if (!map_rva(r, rva, size, &offset) || !walk_relocations(r, offset, size, NULL, &count))
        return 0;
    PeRelocation *out = take(r, count, sizeof *out);
    if (!out) return 0;
    if (!walk_relocations(r, offset, size, out, &count)) return 0;
    r->image->relocations = out;
    r->image->relocation_count = count;
    return 1;
}

static int power_of_two(uint32_t v)
{
    return v && !(v & (v - 1u));
}

static int read_image(Reader *r)
{
    PeImage *image = r->image;
    uint16_t mz, count, optional_size, magic;
    uint32_t pe, signature, directories;
    if (!read16(r, 0, &mz)) return 0;
    if (mz != 0x5a4du) return fail(r, PE_MALFORMED, "no MZ signature");
    if (!read32(r, 0x3c, &pe) || !read32(r, pe, &signature)) return 0;
    if (signature != 0x00004550u) return fail(r, PE_MALFORMED, "no PE signature");
    const uint64_t coff = (uint64_t)pe + 4u, optional = coff + 20u;
    if (!read16(r, coff, &image->machine) || !read16(r, coff + 2u, &count) ||
        !read16(r, coff + 16u, &optional_size) ||
        !read16(r, coff + 18u, &image->characteristics) || !read16(r, optional, &magic)) return 0;
    if (magic != 0x10bu && magic != 0x20bu)
        return fail(r, PE_MALFORMED, "unknown optional header magic");
    image->is_64 = magic == 0x20bu;
    const unsigned fixed = image->is_64 ? 112u : 96u;
    if (optional_size < fixed) return fail(r, PE_MALFORMED, "optional header too small");
    if (!have(r, optional, optional_size))
        return fail(r, PE_TRUNCATED, "optional header past the end of the file");
    uint64_t base;
    if (!read32(r, optional + 16u, &image->entry_rva) ||
        !read_le(r, optional + (image->is_64 ? 24u : 28u), image->is_64 ? 8u : 4u, &base) ||
        !read32(r, optional + 32u, &image->section_alignment) ||
        !read32(r, optional + 36u, &image->file_alignment) ||
        !read32(r, optional + 56u, &image->image_size) ||
        !read32(r, optional + 60u, &image->header_size) ||
        !read16(r, optional + 68u, &image->subsystem) ||
        !read32(r, optional + fixed - 4u, &directories)) return 0;
    image->image_base = base;
    if (!power_of_two(image->section_alignment) || !power_of_two(image->file_alignment) ||
        image->file_alignment > image->section_alignment)
        return fail(r, PE_MALFORMED, "bad section or file alignment");
    /* x86 images with sub-page sections use equal file/section alignment;
     * ordinary page-aligned images use 512..65536-byte file alignment. */
    if ((image->machine == 0x014cu || image->machine == 0x8664u) &&
        (image->file_alignment > 0x10000u ||
         (image->section_alignment < 0x1000u
              ? image->file_alignment != image->section_alignment
              : image->file_alignment < 0x200u)))
        return fail(r, PE_MALFORMED, "bad x86 file alignment");
    if (!image->image_size || image->header_size > image->image_size ||
        image->header_size > r->size)
        return fail(r, PE_MALFORMED, "bad image or header size");
    if ((image->image_size & (image->section_alignment - 1u)) ||
        (image->header_size & (image->file_alignment - 1u)))
        return fail(r, PE_MALFORMED, "image or header size is not aligned");
    if (image->entry_rva >= image->image_size)
        return fail(r, PE_MALFORMED, "entry point outside the image");
    if (directories > 16u || directories > (optional_size - fixed) / 8u)
        return fail(r, PE_MALFORMED, "data directories do not fit the optional header");

    if (count > PE_MAX_SECTIONS) return fail(r, PE_LIMIT, "too many sections");
    const uint64_t table = optional + optional_size;
    if (table + (uint64_t)count * 40u > image->header_size)
        return fail(r, PE_MALFORMED, "section table outside the headers");
    PeSection *sections = take(r, count, sizeof *sections);
    if (!sections) return 0;
    uint64_t previous_end = 0;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t at = table + i * 40u;
        PeSection *s = &sections[i];
        if (!have(r, at, 40)) return fail(r, PE_TRUNCATED, "section table past the end");
        for (size_t k = 0; k < 8u && r->data[at + k]; ++k) {
            const uint8_t c = r->data[at + k];
            s->name[k] = (char)(c >= 0x20u && c <= 0x7eu ? c : '?');
        }
        if (!read32(r, at + 8u, &s->virtual_size) || !read32(r, at + 12u, &s->rva) ||
            !read32(r, at + 16u, &s->raw_size) || !read32(r, at + 20u, &s->raw_offset) ||
            !read32(r, at + 36u, &s->characteristics)) return 0;
        if (s->raw_size && !have(r, s->raw_offset, s->raw_size))
            return fail(r, PE_TRUNCATED, "section data past the end of the file");
        if (s->raw_size && ((s->raw_offset | s->raw_size) & (image->file_alignment - 1u)))
            return fail(r, PE_MALFORMED, "section file data is not aligned");
        if (s->raw_size && (image->machine == 0x014cu || image->machine == 0x8664u) &&
            image->section_alignment < 0x1000u && s->raw_offset != s->rva)
            return fail(r, PE_MALFORMED, "sub-page section offset differs from its address");
        const uint64_t span = s->virtual_size ? s->virtual_size : s->raw_size;
        /* Sections ascend without overlap and stay inside the image. */
        if (s->rva < previous_end || s->rva < image->header_size ||
            (s->rva & (image->section_alignment - 1u)) || s->rva + span > image->image_size)
            return fail(r, PE_MALFORMED, "section address is misplaced");
        previous_end = s->rva + span;
    }
    image->sections = sections;
    image->section_count = count;

    uint32_t rva = 0, size = 0;
    if (directories > 1u && (!read32(r, optional + fixed + 8u, &rva) ||
                             !read32(r, optional + fixed + 12u, &size))) return 0;
    if (!read_imports(r, rva, size)) return 0;
    rva = size = 0;
    if (directories > 5u && (!read32(r, optional + fixed + 40u, &rva) ||
                             !read32(r, optional + fixed + 44u, &size))) return 0;
    return read_relocations(r, rva, size);
}

PeStatus pe_parse(const uint8_t *data, size_t size, PeArena *arena, PeImage *image,
                  const char **error)
{
    Reader r = {data, size, arena, image, "no error", PE_OK};
    if (image) memset(image, 0, sizeof *image);
    if (!data || !arena || !arena->base || arena->used > arena->size || !image) {
        if (error) *error = "missing argument";
        return PE_MALFORMED;
    }
    const size_t arena_save = arena->used;
    if (!read_image(&r)) {
        arena->used = arena_save;
        memset(image, 0, sizeof *image);
    }
    if (error) *error = r.error;
    return r.status;
}
