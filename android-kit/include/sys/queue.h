/* The few BSD tail queue macros that ceserver uses; musl does not provide <sys/queue.h>. */
#ifndef CESERVER_KIT_QUEUE_H
#define CESERVER_KIT_QUEUE_H

#define TAILQ_HEAD(name, type) struct name { struct type *tqh_first; struct type **tqh_last; }
#define TAILQ_ENTRY(type) struct { struct type *tqe_next; struct type **tqe_prev; }
#define TAILQ_FIRST(head) ((head)->tqh_first)
#define TAILQ_NEXT(item, field) ((item)->field.tqe_next)
#define TAILQ_EMPTY(head) ((head)->tqh_first == 0)
#define TAILQ_INIT(head) do { (head)->tqh_first = 0; (head)->tqh_last = &(head)->tqh_first; } while (0)
#define TAILQ_INSERT_TAIL(head, item, field) do { \
    (item)->field.tqe_next = 0; (item)->field.tqe_prev = (head)->tqh_last; \
    *(head)->tqh_last = (item); (head)->tqh_last = &(item)->field.tqe_next; } while (0)
#define TAILQ_REMOVE(head, item, field) do { \
    if ((item)->field.tqe_next) (item)->field.tqe_next->field.tqe_prev = (item)->field.tqe_prev; \
    else (head)->tqh_last = (item)->field.tqe_prev; \
    *(item)->field.tqe_prev = (item)->field.tqe_next; } while (0)
#define TAILQ_FOREACH(item, head, field) \
    for ((item) = (head)->tqh_first; (item); (item) = (item)->field.tqe_next)

#endif
