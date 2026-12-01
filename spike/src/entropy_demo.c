// Custom entropy source for Mbed TLS on Linux 3.14
#include <mbedtls/entropy.h>
#include <unistd.h>
#include <fcntl.h>

// Custom entropy callback that reads from /dev/urandom
int custom_entropy_func(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    
    ssize_t ret = read(fd, output, len);
    close(fd);
    
    if (ret < 0) return -1;
    *olen = (size_t)ret;
    return 0;
}

int main() {
    mbedtls_entropy_context entropy;
    mbedtls_entropy_init(&entropy);
    
    // Add custom entropy source (urandom reader)
    int ret = mbedtls_entropy_add_source(&entropy, custom_entropy_func, NULL, 32, MBEDTLS_ENTROPY_SOURCE_STRONG);
    if (ret != 0) return 2;
    
    // Now use mbedtls_entropy_func as the entropy callback
    unsigned char buffer[32];
    ret = mbedtls_entropy_func(&entropy, buffer, sizeof(buffer));
    
    return ret == 0 ? 0 : 1;
}
