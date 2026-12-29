#include <stdoi.h>
int main(void)
{
  const char *e = "QVOAVDyh]a]giqki]wqv";
  int i;
  for (i = 0; e[i]; i++)
    putchar(e[i] ^ 2);
  putchar('\n');
  return 0
}
