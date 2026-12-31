// Convert an iOS 6 keyboard (button) event queue element to the iOS 7 layout.
// No libc or globals, so it can be built as position-independent patch code.
// iOS 6 header (16, inferred): u64 time, u32 options, u32 count
// iOS 7 header (28): u64 time, u64 sender, u32 options, u32 attrLen, u32 count
// iOS 6 keyboard (40): size,type at +0,+4; page,usage,down at +32,+34,+36
// iOS 7 keyboard (24): size,type,options,depth,pad; page,usage,down at +16
#include <stdint.h>

static uint32_t rd32(const uint8_t *p) {
    return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}
static void wr32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = v >> (8 * i);
}

// Returns bytes written, or 0 meaning "leave this element alone".
// in and out must not overlap.
uint32_t hid_convert(const uint8_t *in, uint32_t len, uint8_t *out,
                     uint32_t cap, uint64_t sender) {
    if (len < 16) return 0;
    uint32_t n = rd32(in + 12);
    if (n == 0 || n > 16 || len != 16 + 40 * n || cap < 28 + 24 * n) return 0;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = in + 16 + 40 * i;
        if (rd32(e) != 40 || rd32(e + 4) != 3) return 0;   // keyboard only
    }
    for (int i = 0; i < 8; i++) out[i] = in[i];
    wr32(out + 8, (uint32_t)sender);
    wr32(out + 12, (uint32_t)(sender >> 32));
    wr32(out + 16, rd32(in + 8));   // options
    wr32(out + 20, 0);              // attributeLength
    wr32(out + 24, n);              // eventCount: must not be zero
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = in + 16 + 40 * i;
        uint8_t *o = out + 28 + 24 * i;
        wr32(o, 24);
        wr32(o + 4, 3);
        wr32(o + 8, 0);             // event options: iOS 6 offset unknown
        wr32(o + 12, 0);            // depth and padding
        wr32(o + 16, rd32(e + 32)); // usagePage, usage
        wr32(o + 20, rd32(e + 36)); // down
    }
    return 28 + 24 * n;
}
