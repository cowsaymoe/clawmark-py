/* Trusted freestanding source oracle. Compile and inspect; never execute. */
typedef unsigned int u32;
typedef unsigned char u8;
#define KEEP __attribute__((noinline, used))

struct record { u32 id; u8 mode; u8 padding[3]; u32 length; };
_Static_assert(__builtin_offsetof(struct record, length) == 8, "length offset");
_Static_assert(sizeof(struct record) == 12, "record size");

volatile u32 observation;

KEEP u32 constant_value(void) {
    __asm__ __volatile__("" ::: "memory");
    return 7;
}
KEEP void record_write(volatile struct record *p, u32 n) {
    p->length = n;
    p->mode = 0xa5;
}
KEEP u8 byte_offset(volatile u8 *p) { return p[13]; }
KEEP u32 word_offset(volatile u32 *p) { return p[2]; }
KEEP u32 unsigned_limit(u32 n) { return n < 0xfffffff9U; }
KEEP int signed_limit(int n) { return n < -7; }
KEEP u32 invoke(u32 (*callback)(void)) { return callback(); }

KEEP u32 entry(volatile struct record *p, u32 n) {
    record_write(p, n);
    observation = byte_offset((volatile u8 *)p);
    return word_offset((volatile u32 *)p) + constant_value() +
           unsigned_limit(n) + signed_limit((int)n) + invoke(constant_value);
}
