/*
 * hl_rt_kick — feed /dev/RT_Monitor with the Honor "kick" ioctl.
 *
 * Recovered read-only from the device's own /system/lib64/libhangdetect_exceptionlog.so
 * (ALT-NX1 / MagicOS 9 / Android 15): the vendor library opens /dev/RT_Monitor
 * O_RDONLY and calls ioctl(fd, 0x8004700a, &uint32_t), logged as
 * "AEEIOCTL_RT_MON_Kick IOCTL". This helper reproduces that single kick.
 *
 * The ioctl number is device/firmware-specific. Validate it on the actual phone
 * with `hl_wd --feed-once` (exit 0) before enabling the watchdog lease. Do not
 * guess this constant on another device/firmware.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>

#define RT_MON_KICK_IOCTL 0x8004700aUL  /* AEEIOCTL_RT_MON_Kick (type 0x70, nr 0x0a, size 4, write) */

int main(void) {
    int fd = open("/dev/RT_Monitor", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "hl_rt_kick: open /dev/RT_Monitor: %s\n", strerror(errno));
        return 1;
    }
    uint32_t out = 0;
    int rc = ioctl(fd, RT_MON_KICK_IOCTL, &out);
    int e = errno;
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "hl_rt_kick: ioctl 0x%x: %s\n", (unsigned)RT_MON_KICK_IOCTL, strerror(e));
        return 2;
    }
    fprintf(stderr, "hl_rt_kick: ok out=%u\n", out);
    return 0;
}
