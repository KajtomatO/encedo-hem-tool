/*
 * osrand.h — the host operating system's random generator.
 *
 * implements: REQ-TOOL-012 (`logs key` draws its challenge from the host,
 *             not from the device it is checking)
 *
 * Linux: getrandom(2); Windows: BCryptGenRandom with the system-preferred
 * RNG; other POSIX systems: /dev/urandom. The SDK exposes no host random
 * source, so the tool has its own. A test seam fixes the bytes.
 */
#ifndef HEM_TOOL_OSRAND_H
#define HEM_TOOL_OSRAND_H

#include <stddef.h>
#include <stdint.h>

/* Fill buf[0 .. n) with random bytes. 0 on success, -1 on a failure (the
 * buffer is then wiped). */
int hem_tool_os_random(uint8_t *buf, size_t n);

/* Test seam: a hook that replaces the OS source (NULL restores it). */
typedef int (*hem_tool_os_random_fn)(uint8_t *buf, size_t n);
void hem_tool_os_random_set_hook(hem_tool_os_random_fn fn);

#endif /* HEM_TOOL_OSRAND_H */
