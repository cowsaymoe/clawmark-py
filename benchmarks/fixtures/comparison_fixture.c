/* Source oracle for static decompiler comparisons. Compile; never execute. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEEP __attribute__((noinline, noclone, used))

struct record {
    uint64_t identifier;
    uint32_t length;
    unsigned char mode;
    unsigned char payload[7];
};

_Static_assert(offsetof(struct record, length) == 8, "oracle length offset");
_Static_assert(offsetof(struct record, payload) == 13, "oracle payload offset");

KEEP int bench_copy_unchecked(const char *input) {
    char buffer[16];
    strcpy(buffer, input);
    return (unsigned char)buffer[0];
}

KEEP int bench_copy_bounded(const char *input, size_t length) {
    char buffer[16];
    if (length >= sizeof buffer) return -1;
    memcpy(buffer, input, length);
    buffer[length] = '\0';
    return (unsigned char)buffer[0];
}

KEEP int bench_format_unchecked(const char *input) {
    return printf(input);
}

KEEP int bench_format_bounded(const char *input) {
    return printf("checked:%s\n", input);
}

KEEP void *bench_alloc_product(size_t count, size_t width) {
    return malloc(count * width);
}

KEEP void *bench_alloc_guarded(size_t count, size_t width) {
    if (width != 0 && count > SIZE_MAX / width) return NULL;
    return malloc(count * width);
}

KEEP unsigned char bench_after_free(char *input) {
    free(input);
    return *(volatile unsigned char *)input;
}

KEEP int bench_command(const char *input) {
    return system(input);
}

KEEP void bench_indexed_write(unsigned char *buffer, size_t index, unsigned char value) {
    buffer[index] = value;
}

KEEP int bench_signed_limit(int value) {
    return value < -7;
}

KEEP int bench_unsigned_limit(uint32_t value) {
    return value < UINT32_C(0xfffffff9);
}

KEEP uint64_t bench_record_update(struct record *record, uint32_t length) {
    record->length = length;
    record->payload[3] = 0xa5;
    return record->identifier + record->mode;
}

KEEP uint32_t bench_checksum(const unsigned char *input, size_t length) {
    uint32_t value = 0;
    for (size_t index = 0; index < length; ++index) {
        value = value * 33U ^ input[index];
    }
    return value;
}

KEEP int bench_indirect_call(int (*callback)(int), int value) {
    return callback(value);
}

KEEP int bench_dispatch(unsigned int operation, const char *input, size_t length) {
    switch (operation) {
    case 0: return bench_copy_unchecked(input);
    case 1: return bench_copy_bounded(input, length);
    case 7: return bench_format_unchecked(input);
    case 9: return bench_command(input);
    default: return -123;
    }
}

KEEP int bench_direct_chain(const char *input, size_t length) {
    return bench_copy_bounded(input, length) + bench_signed_limit((int)length);
}

int main(int argc, char **argv) {
    if (argc < 2) return 0;
    struct record record = {0};
    unsigned char buffer[32] = {0};
    size_t length = (size_t)argc;
    char *allocation = bench_alloc_product(length, 7);
    int result = bench_copy_unchecked(argv[1]);
    result += bench_copy_bounded(argv[1], length);
    result += bench_format_unchecked(argv[1]);
    result += bench_format_bounded(argv[1]);
    result += bench_after_free(allocation);
    result += bench_command(argv[1]);
    bench_indexed_write(buffer, length, (unsigned char)argc);
    result += bench_signed_limit(argc);
    result += bench_unsigned_limit((uint32_t)argc);
    result += (int)bench_record_update(&record, (uint32_t)argc);
    result += (int)bench_checksum(buffer, length);
    result += bench_indirect_call(bench_signed_limit, argc);
    result += bench_dispatch((unsigned int)argc, argv[1], length);
    result += bench_direct_chain(argv[1], length);
    free(bench_alloc_guarded(length, 9));
    return result;
}
