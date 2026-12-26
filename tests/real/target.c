/* Test program for the real ceserver: known values at printed addresses.
 *
 * It opts in to being traced by any process of the same user, which Ubuntu's
 * default ptrace_scope=1 would refuse otherwise. No system setting is changed.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

struct known {
  int8_t i8; uint8_t u8; int16_t i16; uint16_t u16; int32_t i32; uint32_t u32;
  int64_t i64; uint64_t u64; float f32; double f64;
  char utf8[32]; uint16_t utf16[16];
};
struct node { uint64_t pad[2]; struct node *next; uint32_t value; };

static struct known known = {
  -5, 250, -12345, 54321, -123456789, 3000000000u,
  -1234567890123456789LL, 12345678901234567890ULL, 3.14f, 2.718281828459045,
  "h\xc3\xa9llo ceserver", {'W', 'i', 'd', 0xe9, 0x4e2d, 0}};
static struct node third = {{0}, 0, 777}, second = {{0}, &third, 0}, first = {{0}, &second, 0};
static struct node *root = &first;
static volatile int32_t score = 1000;
static volatile uint32_t ticks;
static volatile uint32_t watched;
static volatile int workers_tid[2];

__attribute__((noinline)) void touch(uint32_t v) { watched = v; }

static void *worker(void *arg) {
  int index = (int)(intptr_t)arg;
  workers_tid[index] = (int)syscall(SYS_gettid);
  for (;;) { usleep(20000); __sync_fetch_and_add(&ticks, 1); if (index == 0) touch(ticks); }
  return 0;
}

static volatile int leave;
static void *temporary(void *arg) { while (!leave) usleep(1000); return arg; }

int main(int argc, char **argv) {
  char line[64];
  prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
  /* 8 MiB of its own, a hole after it, and a pattern placed across a page limit */
  size_t big = 8 << 20;
  uint8_t *area = mmap(0, big + 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  munmap(area + big, 8192);
  for (size_t i = 0; i < big; i++) area[i] = (uint8_t)(i * 2654435761u >> 13);
  uint8_t pattern[8] = {0x4b, 0x00, 0xa7, 0x04, 0xc3, 0x03, 0xfe, 0x1a};
  memcpy(area + 100, pattern, 8);
  memcpy(area + 5 * 4096 - 3, pattern, 8);
  pattern[2] = 0x55;
  memcpy(area + big - 8, pattern, 8);

  /* Optional: that many MiB of counters, floats, zeros and pointers in equal parts */
  size_t bulk_size = argc > 1 ? (size_t)atoi(argv[1]) << 20 : 0;
  uint32_t *bulk = 0;
  if (bulk_size) {
    bulk = mmap(0, bulk_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t i = 0; i < bulk_size / 4; i++) {
      size_t part = i >> 18 & 3;
      if (part == 0) bulk[i] = (uint32_t)(i * 2654435761u) >> 12;
      if (part == 1) ((float *)bulk)[i] = (float)(i % 100000) / 8;
      if (part == 2) bulk[i] = 0;
      if (part == 3 && !(i & 1)) *(uint64_t *)&bulk[i] = (uint64_t)&bulk[i * 7 % (bulk_size / 4)];
    }
  }

  pthread_t t, extra;
  pthread_create(&t, 0, worker, (void *)0);
  pthread_create(&t, 0, worker, (void *)1);
  while (!workers_tid[0] || !workers_tid[1]) usleep(1000);

  printf("{\"pid\": %d, \"known\": %lu, \"root\": %lu, \"third_value\": %lu, \"score\": %lu, "
         "\"ticks\": %lu, \"watched\": %lu, \"touch\": %lu, \"area\": %lu, \"area_size\": %lu, "
         "\"workers\": [%d, %d], \"utf8\": %lu, \"utf16\": %lu, \"bulk\": %lu, \"bulk_size\": %lu}\n",
         getpid(), (unsigned long)&known, (unsigned long)&root, (unsigned long)&third.value,
         (unsigned long)&score, (unsigned long)&ticks, (unsigned long)&watched, (unsigned long)&touch,
         (unsigned long)area, (unsigned long)big, workers_tid[0], workers_tid[1],
         (unsigned long)known.utf8, (unsigned long)known.utf16,
         (unsigned long)bulk, (unsigned long)bulk_size);
  fflush(stdout);
  /* Input lines: "+" and "-" change the score, "t" starts a thread, "x" ends it */
  while (fgets(line, sizeof line, stdin)) {
    if (line[0] == 't') { leave = 0; pthread_create(&extra, 0, temporary, 0); }
    if (line[0] == 'x') { leave = 1; pthread_join(extra, 0); }
    if (line[0] == '+') score += 5; else if (line[0] == '-') score -= 5;
    printf("%d\n", score); fflush(stdout);
  }
  return 0;
}
