/*
 * hl_loop_fix — clear the loop device's direct-I/O flag and reset offset/size.
 *
 * The GSI lives on /data (f2fs with inline_data, compression, and inlinecrypt).
 * A loop device created with direct I/O can return EIO reading that file even
 * though normal file reads work. This helper clears LO_FLAGS_DIRECT_IO (and
 * resets offset/sizelimit to the whole file) before prepare.sh mounts it rw.
 *
 * Usage: hl_loop_fix --loop /dev/block/loop42
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/loop.h>

#ifndef LO_FLAGS_DIRECT_IO
#define LO_FLAGS_DIRECT_IO (1U << 3)
#endif

int main(int argc, char **argv) {
    const char *loop = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--loop") && i + 1 < argc) loop = argv[++i];
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("usage: hl_loop_fix --loop /dev/block/loopN\n");
            return 0;
        } else {
            fprintf(stderr, "hl_loop_fix: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (!loop) {
        fprintf(stderr, "hl_loop_fix: --loop is required\n");
        return 2;
    }

    int fd = open(loop, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "hl_loop_fix: open %s: %s\n", loop, strerror(errno));
        return 1;
    }

    struct loop_info64 info;
    if (ioctl(fd, LOOP_GET_STATUS64, &info) < 0) {
        fprintf(stderr, "hl_loop_fix: GET_STATUS64 %s: %s\n", loop, strerror(errno));
        close(fd);
        return 1;
    }

    unsigned old_flags = info.lo_flags;
    info.lo_flags &= ~LO_FLAGS_DIRECT_IO;
    info.lo_offset = 0;
    info.lo_sizelimit = 0;

    if (ioctl(fd, LOOP_SET_STATUS64, &info) < 0) {
        fprintf(stderr, "hl_loop_fix: SET_STATUS64 %s: %s\n", loop, strerror(errno));
        close(fd);
        return 1;
    }

    printf("hl_loop_fix: %s flags 0x%x -> 0x%x (direct_io=%d)\n",
           loop, old_flags, info.lo_flags, !!(info.lo_flags & LO_FLAGS_DIRECT_IO));
    close(fd);
    return 0;
}