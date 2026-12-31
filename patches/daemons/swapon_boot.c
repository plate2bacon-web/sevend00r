#include <stdio.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>

extern int macx_swapon(uint64_t filename, int flags, int size, int priority);

int main(void) {
    const char *path = "/private/var/vm/swapfile0";
    const int sz = 256 * 1024 * 1024;
    mkdir("/private/var/vm", 0755);
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    int ftr = -1;
    if (fd >= 0) {
        ftr = ftruncate(fd, sz);
        close(fd);
    }
    int rc = macx_swapon((uint64_t)(uintptr_t)path, 0, sz, 0);
    FILE *f = fopen("/var/logs/swapon.log", "w");
    if (f) {
        fprintf(f, "fd=%d ftr=%d macx_swapon rc=%d errno=%d (%s)\n", fd, ftr, rc, errno, strerror(errno));
        fclose(f);
    }
    return 0;
}
