#include "lab.h"
#include <stdio.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} }while(0)

static void *sender(void *p) {
    Alert a = { .server = 1, .rule = 0, .time_ns = 5 };
    for (int i = 0; i < 100; i++) audit_send(p, &a);
    return NULL;
}

int main(void) {
    Audit a;
    pthread_t t[4];
    CHECK(audit_start(&a) == 0);
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&t[i], NULL, sender, &a) == 0);
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    CHECK(audit_finish(&a) == 0);
    fprintf(stderr, "Audit tests passed.\n");
    return 0;
}
