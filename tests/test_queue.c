#include "lab.h"
#include <stdio.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} }while(0)

static void *producer(void *p) {
    Queue *q = p;
    Record r = { .severity = "INFO" };
    for (int i = 1; i <= 1000; i++) {
        r.server = i;
        if (!queue_push(q, &r)) break;
    }
    queue_close(q);
    return NULL;
}

int main(void) {
    Queue q;
    Record out, r = { .severity = "INFO" };
    pthread_t t;
    CHECK(queue_init(&q, 1) == 0);
    CHECK(pthread_create(&t, NULL, producer, &q) == 0);
    for (int i = 1; i <= 1000; i++) CHECK(queue_pop(&q, &out) && out.server == i);
    CHECK(queue_pop(&q, &out) == 0);
    pthread_join(t, NULL);
    CHECK(q.peak == 1 && q.accepted == 1000);
    CHECK(queue_push(&q, &r) == 0);
    queue_destroy(&q);
    puts("Queue tests passed.");
    return 0;
}
