#include <sys/stat.h>

/* Use libc's target ABI and legacy-kernel fallback. Zig's C translator
 * makes MIPS musl struct stat opaque. */
int ghm_same_file(const char *a, const char *b)
{
    struct stat one, two;
    return stat(a, &one) == 0 && stat(b, &two) == 0 &&
           one.st_dev == two.st_dev && one.st_ino == two.st_ino;
}
