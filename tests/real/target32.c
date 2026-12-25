/* 32-bit counterpart of target.c, without libc so that no 32-bit library is
 * needed: gcc -m32 -nostdlib -static. Prints its addresses, then waits for stdin
 * to be closed. */
static long call(long number, long a, long b, long c, long d) {
  long result;
  __asm__ volatile("int $0x80" : "=a"(result) : "a"(number), "b"(a), "c"(b), "d"(c), "S"(d) : "memory");
  return result;
}

struct node { unsigned pad; struct node *next; int value; };
static struct node second = {0, 0, 3232}, first = {0, &second, 0};
static struct node *volatile root = &first;
static int guard = -1; /* right after a pointer, a 64-bit read would include it */

static char text[128] = "{\"pid\": ";

static char *number(char *out, unsigned value) {
  char digits[12];
  int n = 0;
  do digits[n++] = '0' + value % 10; while (value /= 10);
  while (n) *out++ = digits[--n];
  return out;
}

static char *copy(char *out, const char *in) {
  while (*in) *out++ = *in++;
  return out;
}

void _start(void) {
  call(172, 0x59616d61, -1, 0, 0); /* prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY) */
  char *out = number(text + 8, call(20, 0, 0, 0, 0));
  out = number(copy(out, ", \"root\": "), (unsigned)&root);
  out = number(copy(out, ", \"value\": "), (unsigned)&second.value);
  out = copy(out, "}\n");
  call(4, 1, (long)text, out - text, 0);
  char byte;
  while (call(3, 0, (long)&byte, 1, 0) > 0) guard--;
  call(1, 0, 0, 0, 0);
}
