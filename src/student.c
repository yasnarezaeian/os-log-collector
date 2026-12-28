#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int queue_init(Queue *q,size_t capacity){
/* STUDENT_BEGIN queue_init */
    if (!q || capacity == 0) return -1;
    memset(q, 0, sizeof *q);        
    q->capacity = capacity;

    q->items[0] = calloc(capacity, sizeof *q->items[0]);
    q->items[1] = calloc(capacity, sizeof *q->items[1]);
    if (!q->items[0] || !q->items[1]) goto fail_items;

    if (pthread_mutex_init(&q->lock, NULL) != 0) goto fail_items;
    if (pthread_cond_init(&q->not_empty, NULL) != 0) goto fail_lock;
    if (pthread_cond_init(&q->not_full, NULL) != 0) goto fail_empty;
    return 0;

fail_empty:
    pthread_cond_destroy(&q->not_empty);
fail_lock:
    pthread_mutex_destroy(&q->lock);
fail_items:
    free(q->items[0]);
    free(q->items[1]);
    return -1;
/* STUDENT_END queue_init */
}
int queue_push(Queue *q,const Record *r){
/* STUDENT_BEGIN queue_push */

    pthread_mutex_lock(&q->lock);
    while (q->count == q->capacity && !q->closed)
        pthread_cond_wait(&q->not_full, &q->lock);
    if (q->closed) {
        pthread_mutex_unlock(&q->lock);
        return 0;
    }
    int lane = strcmp(r->severity, "ERROR") == 0 || strcmp(r->severity, "WARN") == 0;
    size_t tail = (q->head[lane] + q->lane_count[lane]) % q->capacity;
    q->items[lane][tail] = *r;      
    q->lane_count[lane]++;
    q->count++;
    q->accepted++;
    if (q->count > q->peak) q->peak = q->count;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return 1;
/* STUDENT_END queue_push */
}
int queue_pop(Queue *q,Record *r){
/* STUDENT_BEGIN queue_pop */
    pthread_mutex_lock(&q->lock);
    while (q->count == 0 && !q->closed)
        pthread_cond_wait(&q->not_empty, &q->lock);
    if (q->count == 0) {           
        pthread_mutex_unlock(&q->lock);
        return 0;
    }
    int lane;
    if (q->lane_count[0] && q->lane_count[1]) {
        if (q->high_streak < HIGH_BURST) {
            lane = 1;
            q->high_streak++;
        } else {
            lane = 0;
            q->high_streak = 0;
        }
    } else {
        lane = q->lane_count[1] ? 1 : 0;
        q->high_streak = 0;
    }
    *r = q->items[lane][q->head[lane]];
    q->head[lane] = (q->head[lane] + 1) % q->capacity;
    q->lane_count[lane]--;
    q->count--;
    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->lock);
    return 1;
/* STUDENT_END queue_pop */
}
void queue_close(Queue *q){
/* STUDENT_BEGIN queue_close */
    pthread_mutex_lock(&q->lock);
    q->closed = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_cond_broadcast(&q->not_full);
    pthread_mutex_unlock(&q->lock);
/* STUDENT_END queue_close */
}
void queue_destroy(Queue *q){
/* STUDENT_BEGIN queue_destroy */

    pthread_cond_destroy(&q->not_full);
    pthread_cond_destroy(&q->not_empty);
    pthread_mutex_destroy(&q->lock);
    free(q->items[0]);
    free(q->items[1]);

/* STUDENT_END queue_destroy */
}
int engine_init(Engine *e,Clock clock,void *arg){
/* STUDENT_BEGIN engine_init */
    if (!e) return -1;
    memset(e, 0, sizeof *e);               
    e->clock = clock ? clock : monotonic_ns;
    e->clock_arg = arg;
    for (int i = 0; i < MAX_SERVERS; i++) {
        if (pthread_mutex_init(&e->lock[i], NULL) != 0) {
            while (i-- > 0) pthread_mutex_destroy(&e->lock[i]);
            return -1;
        }
    }
    return 0;
/* STUDENT_END engine_init */
}
static int rule_update(Rule *r,unsigned k,int64_t t){
/* STUDENT_BEGIN rule_update */
    if (r->count < k) {
        r->recent[r->count++] = t;
    } else {                            
        memmove(r->recent, r->recent + 1, (k - 1) * sizeof r->recent[0]);
        r->recent[k - 1] = t;
    }
    if (r->count < k || t - r->recent[0] >= 10 * NS) return 0;
    if (r->has_alert && t - r->last_alert < 60 * NS) {
        r->suppressed++;
        return 0;
    }
    r->has_alert = 1;
    r->last_alert = t;
    r->alerts++;
    return 1;
/* STUDENT_END rule_update */
}
void engine_process(Engine *e,const Record *r){
/* STUDENT_BEGIN engine_process */
    int i = r->server - 1;
    if (i < 0 || i >= MAX_SERVERS) return;
    Stats *s = &e->server[i];
    int fire[2] = {0, 0};

    pthread_mutex_lock(&e->lock[i]);
    int64_t t = e->clock(e->clock_arg); 
    s->total++;
    if (strcmp(r->severity, "ERROR") == 0) {
        s->errors++;
        fire[0] = rule_update(&s->rules[0], 5, t);
    } else if (strcmp(r->severity, "WARN") == 0) {
        s->warns++;
        if (strcmp(r->service, "auth") == 0 && strcmp(r->message, "Login failed") == 0)
            fire[1] = rule_update(&s->rules[1], 3, t);
    }
    pthread_mutex_unlock(&e->lock[i]);

    for (int k = 0; k < 2; k++) {      
        if (!fire[k]) continue;
        Alert a = { r->server, k, t };
        if (e->audit)
            audit_send(e->audit, &a);
        else
            printf("ALERT server=%d rule=%s time_ns=%lld\n",
                   a.server, k == 0 ? "ERROR" : "LOGIN", (long long)t);
    }
/* STUDENT_END engine_process */
}
void engine_destroy(Engine *e){
/* STUDENT_BEGIN engine_destroy */
    for (int i = 0; i < MAX_SERVERS; i++)
        pthread_mutex_destroy(&e->lock[i]);
/* STUDENT_END engine_destroy */
}
/* Fixed-size events are small enough for an atomic blocking pipe write.
 * The reader must still tolerate arbitrary short reads and EINTR. */
_Static_assert(sizeof(Alert) <= PIPE_BUF, "Alert must fit in PIPE_BUF");
static int audit_read_loop(int fd) {
/* STUDENT_BEGIN audit_read_loop */
    Alert a;
    size_t got = 0;
    for (;;) {
        ssize_t n = read(fd, (char *)&a + got, sizeof a - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if (n == 0)                   
            return got != 0 || fflush(stdout) != 0;
        got += (size_t)n;
        if (got < sizeof a) continue;  
        if (a.server < 1 || a.server > MAX_SERVERS || a.rule < 0 || a.rule > 1)
            return 1;
        if (printf("ALERT server=%d rule=%s time_ns=%lld\n", a.server,
                   a.rule == 0 ? "ERROR" : "LOGIN", (long long)a.time_ns) < 0 || fflush(stdout) != 0)
            return 1;
        got = 0;
    }
/* STUDENT_END audit_read_loop */
}
int audit_start(Audit *a) {
/* STUDENT_BEGIN audit_start */
    int fd[2];
    a->fd = -1;
    a->pid = -1;
    atomic_store(&a->failed, 0);
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || pipe(fd) != 0) return -1;
    if (fcntl(fd[0], F_SETFD, FD_CLOEXEC) == -1 ||
        fcntl(fd[1], F_SETFD, FD_CLOEXEC) == -1) goto fail;
    fflush(NULL);                 
    pid_t pid = fork();
    if (pid < 0) goto fail;
    if (pid == 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGINT);
        sigaddset(&set, SIGTERM);
        sigprocmask(SIG_BLOCK, &set, NULL);
        close(fd[1]);            
        _exit(audit_read_loop(fd[0]));
    }
    close(fd[0]);
    a->fd = fd[1];
    a->pid = pid;
    return 0;
fail:
    close(fd[0]);
    close(fd[1]);
    return -1;
/* STUDENT_END audit_start */
}
int audit_send(Audit *a, const Alert *event) {
/* STUDENT_BEGIN audit_send */
    ssize_t n;
    do {
        n = write(a->fd, event, sizeof *event);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof *event) {
        atomic_store(&a->failed, 1);
        return -1;
    }
    return 0;
/* STUDENT_END audit_send */
}
int audit_finish(Audit *a) {
/* STUDENT_BEGIN audit_finish */
    if (a->fd >= 0) close(a->fd);  
    a->fd = -1;
    int status;
    pid_t got;
    do {
        got = waitpid(a->pid, &status, 0);
    } while (got < 0 && errno == EINTR);
    if (got != a->pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1;
    return atomic_load(&a->failed) ? -1 : 0;
/* STUDENT_END audit_finish */
}
void *worker(void *p){
/* STUDENT_BEGIN worker */
    WorkerArgs *w = p;
    Record r;
    while (queue_pop(w->queue, &r)) {
        if (w->delay_us) sleep_us(w->delay_us);
        engine_process(w->engine, &r);
    }
    return NULL;
/* STUDENT_END worker */
}
int children_spawn(Children *c,int n,int port,int records,unsigned delay,unsigned seed){
/* STUDENT_BEGIN children_spawn */
    memset(c, 0, sizeof *c);
    if (n < 1 || n > MAX_SERVERS) return -1;
    c->n = n;
    for (int i = 0; i < n; i++) {
        char p[16], id[16], rec[16], d[16], s[16];
        snprintf(p, sizeof p, "%d", port);
        snprintf(id, sizeof id, "%d", i + 1);
        snprintf(rec, sizeof rec, "%d", records);
        snprintf(d, sizeof d, "%u", delay);
        snprintf(s, sizeof s, "%u", seed);
        pid_t pid = fork();
        if (pid < 0) {
            c->failed = 1;
            return -1;
        }
        if (pid == 0) {
            sigset_t set;
            sigemptyset(&set);
            sigaddset(&set, SIGINT);
            sigaddset(&set, SIGTERM);
            sigprocmask(SIG_UNBLOCK, &set, NULL);
            execl("./bin/loggen", "loggen", p, id, rec, d, s, (char *)NULL);
            _exit(127);            
        }
        c->pid[i] = pid;
    }
    return 0;
/* STUDENT_END children_spawn */
}
void children_poll(Children *c){
/* STUDENT_BEGIN children_poll */
    for (int i = 0; i < c->n; i++) {
        if (c->pid[i] <= 0) continue;
        int status;
        pid_t got = waitpid(c->pid[i], &status, WNOHANG);
        if (got == 0 || (got < 0 && errno == EINTR)) continue;
        if (got < 0 ||
            (WIFEXITED(status) && WEXITSTATUS(status) != 0) ||
            (WIFSIGNALED(status) && WTERMSIG(status) != SIGTERM))
            c->failed = 1;
        c->pid[i] = 0;             
    }

/* STUDENT_END children_poll */
}
void children_stop(Children *c){
/* STUDENT_BEGIN children_stop */
    for (int i = 0; i < c->n; i++)
        if (c->pid[i] > 0) kill(c->pid[i], SIGTERM);
/* STUDENT_END children_stop */
}
void children_join(Children *c){
/* STUDENT_BEGIN children_join */
    for (int i = 0; i < c->n; i++) {
        if (c->pid[i] <= 0) continue;
        int status;
        pid_t got;
        do {
            got = waitpid(c->pid[i], &status, 0);
        } while (got < 0 && errno == EINTR);
        if (got < 0 ||
            (WIFEXITED(status) && WEXITSTATUS(status) != 0) ||
            (WIFSIGNALED(status) && WTERMSIG(status) != SIGTERM))
            c->failed = 1;
        c->pid[i] = 0;
    }
/* STUDENT_END children_join */
}
/* Provided callback adapter; queue_push copies the temporary input record. */
static int on_record(void *p,const Record *r){return queue_push(p,r);}
int run_project(int n,int workers,size_t capacity,int records,unsigned delay,unsigned seed,unsigned work_us){
/* STUDENT_BEGIN run_project */
    Queue q;
    Engine e;
    Audit audit;
    Children c = {0};
    Input *in = NULL;
    int port = 0, nw = 0, started = 0, error = 0, interrupted = 0;
    int64_t start = monotonic_ns(NULL);

    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    if (workers < 1 || pthread_sigmask(SIG_BLOCK, &set, NULL) != 0) return 1;

    if (queue_init(&q, capacity) != 0) return 1;
    if (engine_init(&e, NULL, NULL) != 0) {
        queue_destroy(&q);
        return 1;
    }
    pthread_t *tid = calloc((size_t)workers, sizeof *tid);
    if (!tid || audit_start(&audit) != 0) {
        free(tid);
        engine_destroy(&e);
        queue_destroy(&q);
        return 1;
    }
    e.audit = &audit;
    WorkerArgs args = { &q, &e, work_us };

    in = input_open(n, &port);
    if (!in || children_spawn(&c, n, port, records, delay, seed) != 0) error = 1;
    while (!error && nw < workers) {
        if (pthread_create(&tid[nw], NULL, worker, &args) != 0) error = 1;
        else nw++;
    }
    if (!error) {
        if (input_start(in, on_record, &q) != 0) error = 1;
        else {
            started = 1;
            fprintf(stderr, "READY\n");
        }
    }

    while (!error) {
        children_poll(&c);
        int done = input_done(in);
        int bad = c.failed || input_failed(in) || atomic_load(&audit.failed);
        struct timespec wait = { 0, 1000000 };     
        if (sigtimedwait(&set, NULL, &wait) > 0) {
            interrupted = 1;
            break;
        }
        if (bad) error = 1;
        else if (done) break;
    }

    if (error || interrupted) {
        if (in) stop_input(in);
        children_stop(&c);
    }
    if (started) {
        while (!input_done(in)) sleep_us(1000);
        join_input(in);
    }
    queue_close(&q);
    for (int i = 0; i < nw; i++) pthread_join(tid[i], NULL);
    children_join(&c);
    if (!interrupted && (c.failed || (in && input_failed(in)))) error = 1;
    if (audit_finish(&audit) != 0) error = 1;

    struct rusage u = {0};
    getrusage(RUSAGE_SELF, &u);
    double cpu = u.ru_utime.tv_sec + u.ru_stime.tv_sec
               + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
    double seconds = (double)(monotonic_ns(NULL) - start) / NS;
    print_summary(&q, &e, interrupted, error, seconds, cpu, u.ru_maxrss);

    if (in) input_free(in);
    engine_destroy(&e);
    queue_destroy(&q);
    free(tid);
    return error;
/* STUDENT_END run_project */
}