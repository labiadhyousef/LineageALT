#include "hl_binder_common.h"

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 2) {
        fprintf(stderr, "usage: %s <private-binder-device>\n", argv[0]);
        return 2;
    }

    struct hl_binder b;
    if (hl_open_binder(argv[1], &b) != 0) {
        return 1;
    }

    if (hl_set_context_mgr_ext(b.fd) == 0) {
        printf("MGR_B_UNEXPECTED_SUCCESS device=%s\n", argv[1]);
        hl_print_domain("MGR_B_UNEXPECTED_SUCCESS");
        fflush(stdout);
        return 1;
    }

    int e = errno;
    if (e == EBUSY) {
        printf("MGR_B_EBUSY errno=%d\n", e);
    } else {
        printf("MGR_B_FAIL errno=%d (%s)\n", e, strerror(e));
    }
    hl_print_domain(e == EBUSY ? "MGR_B_EBUSY" : "MGR_B_FAIL");
    fflush(stdout);
    return e == EBUSY ? 0 : 2;
}
