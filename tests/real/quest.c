/* A very small "game", to practise on: the state is on the heap, behind
 * pointers, and moves at every start. Built twice: VERSION 2 has more code and
 * more globals, and one new field, so that every address differs.
 *
 * Prints the true addresses once, for whoever checks the answers. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef VERSION
#define VERSION 1
#endif

struct stats {
  int32_t health, max_health;
  float speed;
  int32_t level;
  double experience;
  char name[24];
};
struct player {
  const char *kind;
  struct stats *stats;
  int32_t gold;
  float x, y;
#if VERSION == 2
  int32_t guild;
#endif
  uint32_t steps;
};
struct world {
  uint64_t seed;
  int32_t day;
  int32_t count;
  struct player *players[4];
};

#if VERSION == 2
static int32_t weather[512] = {1};
__attribute__((noinline)) int forecast(int day) { return weather[day & 511] * 3 + day; }
#endif
static struct world *world;
static int32_t difficulty = 3;
static volatile uint32_t frames;

__attribute__((noinline)) void hurt(struct player *p, int amount) {
  int real = amount * difficulty / 3;
  p->stats->health = p->stats->health > real ? p->stats->health - real : 0;
}
__attribute__((noinline)) void earn(struct player *p, int amount) {
  p->gold += amount;
  p->stats->experience += amount * 0.5;
}
__attribute__((noinline)) void walk(struct player *p) {
  p->x += p->stats->speed * 0.1f;
  p->y -= p->stats->speed * 0.05f;
  p->steps++;
}

static struct player *spawn(const char *kind, const char *name, int health, int gold, float speed) {
  for (int i = rand() % 40; i > 0; i--) if (!malloc(16 + rand() % 200)) abort(); /* uneven heap */
  struct player *p = calloc(1, sizeof *p);
  p->stats = calloc(1, sizeof *p->stats);
  p->kind = kind;
  p->gold = gold;
  p->stats->health = p->stats->max_health = health;
  p->stats->speed = speed;
  p->stats->level = 7;
  p->stats->experience = gold * 1.25;
  strncpy(p->stats->name, name, sizeof p->stats->name - 1);
  return p;
}

static void *live(void *arg) {
  for (;;) {
    usleep(20000);
    frames++;
    walk(world->players[0]);
  }
  return arg;
}

int main(void) {
  char line[64];
  prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
  srand(getpid());
  world = calloc(1, sizeof *world);
  world->seed = 0x51E57A11C0FFEEull;
  world->day = 12;
  world->count = 2;
  world->players[0] = spawn("knight", "Alinor", 180, 325, 4.5f);
  world->players[1] = spawn("wizard", "Bertrand", 95, 1210, 3.25f);
#if VERSION == 2
  world->day = forecast(12) % 7 + 12;
#endif
  pthread_t thread;
  pthread_create(&thread, 0, live, 0);
  printf("{\"pid\": %d, \"world\": %lu, \"health\": %lu, \"gold\": %lu, \"stats\": %lu, \"other_stats\": %lu, "
         "\"player\": %lu, \"other_player\": %lu, \"difficulty\": %lu, \"hurt\": %lu, \"earn\": %lu, \"walk\": %lu, \"x\": %lu}\n",
         getpid(), (unsigned long)&world, (unsigned long)&world->players[0]->stats->health,
         (unsigned long)&world->players[0]->gold, (unsigned long)world->players[0]->stats,
         (unsigned long)world->players[1]->stats, (unsigned long)world->players[0],
         (unsigned long)world->players[1], (unsigned long)&difficulty, (unsigned long)&hurt,
         (unsigned long)&earn, (unsigned long)&walk, (unsigned long)&world->players[0]->x);
  fflush(stdout);
  /* "h 10" hurts the first player, "e 5" makes them richer; answers "health gold" */
  while (fgets(line, sizeof line, stdin)) {
    int amount = atoi(line + 1);
    if (line[0] == 'h') hurt(world->players[0], amount);
    if (line[0] == 'e') earn(world->players[0], amount);
    printf("%d %d\n", world->players[0]->stats->health, world->players[0]->gold);
    fflush(stdout);
  }
  return 0;
}
