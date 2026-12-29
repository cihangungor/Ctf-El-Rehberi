#include <stdio.h>
#include <stdint.h>
#include <string.h>
void tea(uint32_t *v, const uint32_t *k) {
  uint32_t a = v[0], b = v[1], s = 0;
  for (int i = 0; i < 32; i++) {
    s += 0x9E3779B9;
    a += ((b << 4) + k[0]) ^ (b + s) ^ ((b >> 5) + k[1]);
    b += ((a << 4) + k[2]) ^ (a + s) ^ ((a >> 5) + k[3]);
  }
  v[0] = a; v[1] = b;
}
int main() {
  char buf[64] = "REDACTED";
  uint32_t k[4] = {0xdead, 0xbeef, 0xcafe, 0xbabe};
  int n = (strlen(buf) + 7) / 8 * 8;
  for (int i = 0; i < n; i += 8) tea((uint32_t *)(buf + i), k);
  for (int i = 0; i < n; i++) printf("%02x", (unsigned char)buf[i]);
  puts("");
}
