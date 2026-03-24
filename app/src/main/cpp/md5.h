#ifndef MD5_H
#define MD5_H

#include <stdint.h>
#include <stddef.h>

void compute_md5_bin(const void* input, size_t len, unsigned char output[16]);

#endif // MD5_H
