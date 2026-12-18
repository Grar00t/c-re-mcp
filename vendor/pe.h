/* Host-side reader for PE/COFF executable images: headers, sections, import
 * tables and base relocations. It reads a byte buffer, checks every offset,
 * and allocates only from a caller supplied arena. It never loads or runs the
 * image. */
#ifndef NATIVE_PE_H
#define NATIVE_PE_H

#include <stddef.h>
#include <stdint.h>

#define PE_MAX_SECTIONS 96u
#define PE_MAX_IMPORT_LIBRARIES 1024u
#define PE_MAX_SYMBOLS 65536u
#define PE_MAX_RELOCATIONS 262144u
#define PE_MAX_NAME 512u

typedef enum {
    PE_OK = 0,
    PE_TRUNCATED,   /* a structure reaches past the end of the file */
    PE_MALFORMED,   /* a field contradicts the format */
    PE_LIMIT,       /* more entries than this reader accepts */
    PE_NO_MEMORY    /* the arena is too small */
} PeStatus;

typedef struct {
    unsigned char *base;
    size_t size, used;
} PeArena;

typedef struct {
    char name[9];
    uint32_t virtual_size, rva, raw_size, raw_offset, characteristics;
} PeSection;

typedef struct {
    const char *name;   /* NULL for an import by ordinal */
    uint16_t hint, ordinal;
} PeSymbol;

typedef struct {
    const char *library;
    uint32_t address_table_rva;
    const PeSymbol *symbols;
    size_t symbol_count;
} PeImport;

typedef struct {
    uint32_t rva;
    uint8_t type;
} PeRelocation;

typedef struct {
    uint16_t machine, subsystem, characteristics;
    int is_64;
    uint64_t image_base;
    uint32_t entry_rva, section_alignment, file_alignment, image_size, header_size;
    const PeSection *sections;
    size_t section_count;
    const PeImport *imports;
    size_t import_count;
    const PeRelocation *relocations; /* padding entries of type 0 are omitted */
    size_t relocation_count;
} PeImage;

/* On success fills *image with pointers into the arena; the input buffer is not
 * referenced afterwards. Import descriptors stay within the declared directory
 * and each address table, including its terminator, must be file backed. This
 * validates image structure only; it does not resolve DLLs or authorize entry.
 * Arena allocations begin at 64-byte aligned addresses.
 * Output pointers remain valid until the arena is reused or released.
 * On failure *error is a static description, *image is zeroed, and the
 * arena allocation cursor is unchanged. Prior allocations remain valid. */
PeStatus pe_parse(const uint8_t *data, size_t size, PeArena *arena, PeImage *image,
                  const char **error);

#endif
