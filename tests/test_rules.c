#include "lab.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} }while(0)

static int64_t fake_clock(void *arg) { return *(int64_t *)arg; }

static void send_at(Engine *e, int64_t *now, int sec, const Record *r) {
    *now = sec * NS;
    engine_process(e, r);
}

int main(void) {
    Engine e;
    int64_t now = 0;
    CHECK(engine_init(&e, fake_clock, &now) == 0);

    Record err = { .server = 1, .severity = "ERROR" };
    for (int t = 0; t <= 4; t++) send_at(&e, &now, t, &err);
    CHECK(e.server[0].rules[0].alerts == 1);
    send_at(&e, &now, 5, &err);
    CHECK(e.server[0].rules[0].suppressed == 1);
    for (int t = 60; t <= 64; t++) send_at(&e, &now, t, &err);
    CHECK(e.server[0].rules[0].alerts == 2);

    err.server = 2;
    const int times[] = {0, 1, 2, 3, 10};
    for (int i = 0; i < 5; i++) send_at(&e, &now, times[i], &err);
    CHECK(e.server[1].rules[0].alerts == 0);

    Record login = { .server = 3, .service = "auth", .severity = "WARN", .message = "Login failed" };
    Record other = login;
    strcpy(other.message, "Disk almost full");
    send_at(&e, &now, 100, &login);
    send_at(&e, &now, 101, &other);
    send_at(&e, &now, 101, &login);
    CHECK(e.server[2].rules[1].alerts == 0);
    send_at(&e, &now, 102, &login);
    CHECK(e.server[2].rules[1].alerts == 1);
    CHECK(e.server[2].warns == 4);

    engine_destroy(&e);
    puts("Rule tests passed.");
    return 0;
}