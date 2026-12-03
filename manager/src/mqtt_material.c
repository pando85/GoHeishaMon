/* libc supplies the right struct stat and legacy fstat ABI on MIPS O32. */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int ghm_open_private_mqtt_pem(const char *dir, const char *name, uid_t owner) {
    struct stat s;
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return -1;
    if (fstat(d, &s) || s.st_uid != owner || (s.st_mode & 0777) != 0700) {
        close(d);
        return -1;
    }
    int f = openat(d, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(d);
    if (f < 0) return -1;
    if (fstat(f, &s) || !S_ISREG(s.st_mode) || s.st_uid != owner ||
        s.st_nlink != 1 || (s.st_mode & 0777) != 0600) {
        close(f);
        return -1;
    }
    return f;
}
