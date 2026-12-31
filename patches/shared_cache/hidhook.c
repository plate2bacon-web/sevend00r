// Wrapper for IOHIDEventCreateWithBytes(allocator, bytes, length).
// orig_create must be an assembly trampoline: the displaced first
// instructions of the real function, then a branch back into it.
#include "hidconv.c"

typedef const void *Ref;
extern Ref orig_create(Ref alloc, const uint8_t *bytes, long len)
    __attribute__((visibility("hidden")));

Ref hook_create(Ref alloc, const uint8_t *bytes, long len) {
    uint8_t buf[28 + 24 * 16];
    uint32_t n = 0;
    if (bytes && len > 0)
        n = hid_convert(bytes, (uint32_t)len, buf, sizeof buf, 0);
    // n == 0: not an iOS 6 button element, so pass it through untouched
    return n ? orig_create(alloc, buf, n) : orig_create(alloc, bytes, len);
}
