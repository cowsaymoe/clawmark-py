/*
 * ctx_size_model.c -- PoC #1 for winlogon.exe 10.0.26100.9444
 *
 * Faithful transcription of three winlogon routines, taken from the disassembly
 * of the shipped binary (SHA-256 e2fc3b31ce2c45f33c1035549511be8fca08679353e79823f4eca38d99e2ea9f):
 *
 *   get_wide_string_byte_size   0x1400a10b8
 *   compute_record_size         0x1400a102c   <-- the defect
 *   func_1400a1fd4 (size half)  0x1400a1fd4   <-- the overflow-checked accumulator that does not help
 *
 * This program touches nothing on the system. It demonstrates that
 * compute_record_size reports SUCCESS with a computed size that is smaller than
 * the data pack_record_fields will subsequently memcpy, and that the caller's
 * overflow checks cannot detect it.
 *
 * Build (any platform):
 *     cl /W4 /Fe:ctx_size_model.exe ctx_size_model.c      (MSVC)
 *     gcc -Wall -Wextra -O0 -o ctx_size_model ctx_size_model.c
 */

#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* The 0x20-byte security-context record, per winlogon's own NDR type  */
/* format string at 0x1400c57d2:                                        */
/*   1a 03 20 00 .. 36 36 36 08 0d 5b  => {ptr, ptr, ptr, long, long}   */
/*   1b 00 01 00 19 00 18 00 .. 02 5b  => buf is [size_is(len)] byte*,  */
/*                                        len = ULONG at offset 0x18    */
/* ------------------------------------------------------------------ */
typedef struct CTX_RECORD {
    const uint16_t *str_a;      /* +0x00  [unique,string] wchar_t*      */
    const uint16_t *str_b;      /* +0x08  [unique,string] wchar_t*      */
    const uint8_t  *buf;        /* +0x10  [unique,size_is(len)] byte*   */
    uint32_t        len;        /* +0x18  conformance value             */
    uint32_t        flags;      /* +0x1C                                */
} CTX_RECORD;

/* ------------------------------------------------------------------ */
/* 0x1400a10b8 -- bounded wide-string sizer.                            */
/* Caps at max_chars characters; returns byte size INCLUDING the NUL.   */
/* ------------------------------------------------------------------ */
static int get_wide_string_byte_size(const uint16_t *s,
                                     uint32_t max_chars,
                                     int allow_null,
                                     uint32_t *out_byte_size)
{
    if (s != NULL) {
        uint32_t n = 0;
        while (s[n] != 0) n++;
        if (n != 0) {
            if (n > max_chars) return 0;              /* 0x1400a10e0: reject */
            *out_byte_size = n * 2u + 2u;             /* 0x1400a10e4          */
            return 1;
        }
    }
    if (!allow_null) return 0;
    *out_byte_size = 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* 0x1400a102c -- THE DEFECT.                                           */
/*                                                                      */
/*   0x1400a1086  mov r11d, dword [rbx + 0x18]   ; extra = record->len  */
/*   0x1400a1092  add ecx, r11d                  ; no carry check       */
/*   0x1400a1095  add eax, 0x20                                          */
/*   0x1400a1098  add ecx, eax                   ; no carry check       */
/*   0x1400a109d  mov dword [rdi], ecx                                   */
/* ------------------------------------------------------------------ */
static int compute_record_size(const CTX_RECORD *record, int32_t *out_size)
{
    uint32_t extra = 0, len_a = 0, len_b = 0;

    *out_size = 0;
    if (record == NULL) return 1;

    if (!get_wide_string_byte_size(record->str_a, 0x80, 1, &len_a)) return 0;
    if (!get_wide_string_byte_size(record->str_b, 0x80, 1, &len_b)) return 0;

    if (record->buf != NULL)
        extra = record->len;                    /* raw 32-bit, unvalidated */

    /* Exactly the three unguarded 32-bit adds from the disassembly. */
    *out_size = (int32_t)(len_b + extra + len_a + 0x20u);
    return 1;
}

/* ------------------------------------------------------------------ */
/* 0x1400a0f30 pack_record_fields -- what actually gets copied.         */
/*   0x1400a0fe9  mov r8d, dword [r14 + 0x18]  ; n = record->len, raw   */
/* We only need the byte count, not the copy itself.                    */
/* ------------------------------------------------------------------ */
static uint64_t bytes_pack_will_write(const CTX_RECORD *record)
{
    uint32_t len_a = 0, len_b = 0;
    uint64_t total = 0x20;                      /* fixed record header */

    if (record == NULL) return 0;
    (void)get_wide_string_byte_size(record->str_a, 0x80, 1, &len_a);
    (void)get_wide_string_byte_size(record->str_b, 0x80, 1, &len_b);

    total += len_a;
    total += len_b;
    if (record->buf != NULL)
        total += (uint64_t)record->len;         /* 64-bit here: the TRUE size */
    return total;
}

/* ------------------------------------------------------------------ */
/* 0x1400a1fd4 -- the caller's guarded accumulation, abridged to the    */
/* step that consumes compute_record_size's result:                     */
/*                                                                      */
/*   uVar5 = local_80 + uVar2;  if (uVar2 <= uVar5) { ...accept... }    */
/*                                                                      */
/* This detects a wrap when ADDING the record size. It cannot detect a  */
/* record size that was ALREADY wrapped.                                */
/* ------------------------------------------------------------------ */
static int caller_accumulate(uint32_t running, uint32_t record_size, uint32_t *out)
{
    uint32_t sum = running + record_size;
    if (running > sum) return 0;                /* the existing overflow guard */
    *out = sum;
    return 1;
}

static void trial(const char *label, CTX_RECORD *r)
{
    int32_t  computed = 0;
    uint32_t alloc_running = 0x188;             /* fixed base from 0x1400a1fd4 */
    uint32_t alloc_total   = 0;
    uint64_t will_write;
    int ok, accepted;

    ok = compute_record_size(r, &computed);
    will_write = bytes_pack_will_write(r);
    accepted = caller_accumulate(alloc_running, (uint32_t)computed, &alloc_total);

    printf("  %-28s record->len = 0x%08X\n", label, r->len);
    printf("      compute_record_size()     -> %s, *out_size = 0x%08X (%u)\n",
           ok ? "SUCCESS" : "failure", (uint32_t)computed, (uint32_t)computed);
    printf("      caller overflow guard     -> %s, running total = 0x%08X\n",
           accepted ? "ACCEPTED" : "rejected", alloc_total);
    printf("      pack_record_fields writes -> %llu bytes (0x%llX)\n",
           (unsigned long long)will_write, (unsigned long long)will_write);

    if (ok && accepted && will_write > (uint64_t)(uint32_t)computed) {
        printf("      >>> MISMATCH: copy exceeds accounted size by %llu bytes\n",
               (unsigned long long)(will_write - (uint64_t)(uint32_t)computed));
    } else {
        printf("      (consistent)\n");
    }
    printf("\n");
}

int main(void)
{
    static const uint8_t dummy[1] = { 0 };
    CTX_RECORD r;

    printf("winlogon.exe 10.0.26100.9444 - compute_record_size (0x1400a102c)\n");
    printf("size accounting vs. pack_record_fields (0x1400a0f30) copy length\n\n");

    printf("Wrap threshold: record->len >= 2^32 - (0x102 + 0x102 + 0x20) = 0x%08X\n\n",
           (uint32_t)(0x100000000ULL - (0x102 + 0x102 + 0x20)));

    /* Benign case: small blob, everything agrees. */
    memset(&r, 0, sizeof r);
    r.buf = dummy;
    r.len = 0x100;
    trial("benign", &r);

    /* Largest non-wrapping blob. */
    memset(&r, 0, sizeof r);
    r.buf = dummy;
    r.len = 0xFFFFFFDFu;
    trial("largest non-wrapping", &r);

    /* Wraps to exactly zero. */
    memset(&r, 0, sizeof r);
    r.buf = dummy;
    r.len = 0xFFFFFFE0u;
    trial("wraps to 0", &r);

    /* Wraps to a small positive value. */
    memset(&r, 0, sizeof r);
    r.buf = dummy;
    r.len = 0xFFFFFFF0u;
    trial("wraps to 0x10", &r);

    printf("In the shipped binary the wrapped value reaches HeapAlloc at 0x1400a2290,\n"
           "and pack_record_fields then memcpy's record->len bytes into that block.\n");
    return 0;
}
