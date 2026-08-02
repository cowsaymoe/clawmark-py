# Builds the ClawMark test sample.
#
# Flags are chosen so the binary resembles something you would actually be
# handed for analysis, not something tuned to decompile nicely:
#
#   -O1        real builds are optimized; -O0 flatters the decompiler
#   -no-pie    fixed addresses make source/output comparison easier to follow
#   -w         the vulnerabilities are the point, so silence the warnings
#
# `make stripped` additionally removes the symbol table, which is the harder
# and more realistic case: function names have to be recovered rather than read.

CC      ?= gcc
CFLAGS  ?= -O1 -no-pie -w
TARGET   = vulnsample

all: $(TARGET)

$(TARGET): vulnsample.c
	$(CC) $(CFLAGS) -o $@ $<

stripped: vulnsample.c
	$(CC) $(CFLAGS) -o $(TARGET)_stripped $<
	strip $(TARGET)_stripped

clean:
	rm -f $(TARGET) $(TARGET)_stripped

.PHONY: all stripped clean
