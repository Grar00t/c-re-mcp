CC ?= gcc
CFLAGS_VENDOR := -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -Ivendor
CFLAGS_STRICT := -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -Ivendor
SAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
LDFLAGS := -lm

.PHONY: all check clean
all: re-mcp

build:
	mkdir -p build

build/pe.o: vendor/pe.c vendor/pe.h | build
	$(CC) $(CFLAGS_VENDOR) -c vendor/pe.c -o $@

build/re-mcp.o: src/re-mcp.c vendor/pe.h | build
	$(CC) $(CFLAGS_STRICT) -c src/re-mcp.c -o $@

re-mcp: build/re-mcp.o build/pe.o
	$(CC) -o $@ build/re-mcp.o build/pe.o $(LDFLAGS)

build/re-mcp-san: src/re-mcp.c vendor/pe.c vendor/pe.h | build
	$(CC) -std=c11 $(SAN_FLAGS) -Wall -Wextra -Wpedantic -Werror -Ivendor -c vendor/pe.c -o build/pe-san.o
	$(CC) -std=c11 $(SAN_FLAGS) -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -Ivendor -c src/re-mcp.c -o build/re-mcp-san.o
	$(CC) $(SAN_FLAGS) -o $@ build/re-mcp-san.o build/pe-san.o $(LDFLAGS)

check: build/re-mcp-san
	BIN=./build/re-mcp-san ./tests/run_checks.sh

clean:
	rm -rf build re-mcp
