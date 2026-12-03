/* Exhaustive scanner for hash-conjunction predicates
 *   AND_j ( h_{c_j}(x) ^ h_{c0}(x) == K_j ),
 *   h_c(x) = c * f(c * (x ^ c)),  f(y) = y ^ ((y >> 32) >> (y >> 60))   (all mod 2^64, logical shifts)
 * over the arithmetic progression x = lo + i*step, 0 <= i < count (wrapping mod 2^64).
 * Prints every x satisfying ALL equations, and counts x satisfying each single equation.
 * usage: hashpred_scan threads lo count step c0 c1 K1 [c2 K2 ...]   (hex or decimal)
 * build: cc -O3 -pthread -o hashpred_scan hashpred_scan.c
 */
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXEQ 8
static uint64_t C0, CJ[MAXEQ], KJ[MAXEQ], LO, COUNT, STEP;
static int NEQ, NTH;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t single_hits[MAXEQ], all_hits;

static inline uint64_t h(uint64_t c, uint64_t x) {
    uint64_t y = c * (x ^ c);
    return c * (((y >> 32) >> (y >> 60)) ^ y);
}

typedef struct { uint64_t a, b; } range_t;

static void *work(void *arg) {
    range_t *r = (range_t *)arg;
    uint64_t local[MAXEQ] = {0}, lall = 0;
    for (uint64_t i = r->a; i < r->b; i++) {
        uint64_t x = LO + i * STEP;
        uint64_t h0 = h(C0, x);
        int ok = 1;
        for (int j = 0; j < NEQ; j++) {
            if ((h(CJ[j], x) ^ h0) == KJ[j]) local[j]++; else ok = 0;
            if (!ok && j == 0) break;  /* single counts for j>0 only tracked when eq0 holds */
        }
        if (ok) {
            lall++;
            pthread_mutex_lock(&mu);
            printf("SOLUTION 0x%016" PRIx64 "\n", x);
            fflush(stdout);
            pthread_mutex_unlock(&mu);
        }
    }
    pthread_mutex_lock(&mu);
    for (int j = 0; j < NEQ; j++) single_hits[j] += local[j];
    all_hits += lall;
    pthread_mutex_unlock(&mu);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 8 || (argc - 6) % 2) { fprintf(stderr, "usage\n"); return 2; }
    NTH = atoi(argv[1]);
    LO = strtoull(argv[2], 0, 0); COUNT = strtoull(argv[3], 0, 0); STEP = strtoull(argv[4], 0, 0);
    C0 = strtoull(argv[5], 0, 0);
    NEQ = (argc - 6) / 2;
    if (NEQ > MAXEQ) return 2;
    for (int j = 0; j < NEQ; j++) { CJ[j] = strtoull(argv[6 + 2 * j], 0, 0); KJ[j] = strtoull(argv[7 + 2 * j], 0, 0); }
    pthread_t th[256]; range_t rg[256];
    if (NTH < 1 || NTH > 256) NTH = 1;
    uint64_t chunk = COUNT / NTH;
    for (int t = 0; t < NTH; t++) {
        rg[t].a = chunk * t; rg[t].b = (t == NTH - 1) ? COUNT : chunk * (t + 1);
        pthread_create(&th[t], 0, work, &rg[t]);
    }
    for (int t = 0; t < NTH; t++) pthread_join(th[t], 0);
    printf("DONE count=%" PRIu64 " all=%" PRIu64, COUNT, all_hits);
    for (int j = 0; j < NEQ; j++) printf(" eq%d=%" PRIu64, j, single_hits[j]);
    printf("\n");
    return 0;
}
