#define _POSIX_C_SOURCE 200809L
#include <cpuid.h>
#include <errno.h>
#include <gcrypt.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <x86intrin.h>

static void fail(const char *what, gcry_error_t err)
{
    fprintf(stderr, "%s: %s\n", what, gcry_strerror(err));
    exit(1);
}

static void hex_encode(const unsigned char *src, size_t len, char *dst)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[2 * i] = digits[src[i] >> 4];
        dst[2 * i + 1] = digits[src[i] & 15];
    }
    dst[2 * len] = 0;
}

static void mpi_hex(gcry_mpi_t mpi, char dst[65])
{
    unsigned char bytes[32];
    size_t len = 0;
    gcry_error_t err = gcry_mpi_print(GCRYMPI_FMT_USG, bytes, sizeof(bytes), &len, mpi);
    if (err || len > sizeof(bytes))
        fail("MPI export", err ? err : GPG_ERR_TOO_LARGE);

    memset(dst, '0', 64);
    dst[64] = 0;
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        size_t j = 2 * (sizeof(bytes) - len + i);
        dst[j] = digits[bytes[i] >> 4];
        dst[j + 1] = digits[bytes[i] & 15];
    }
}

static gcry_mpi_t sexp_mpi(gcry_sexp_t sexp, const char *name)
{
    gcry_sexp_t item = gcry_sexp_find_token(sexp, name, 0);
    if (!item) {
        fprintf(stderr, "Missing S-expression field: %s\n", name);
        exit(1);
    }
    gcry_mpi_t mpi = gcry_sexp_nth_mpi(item, 1, GCRYMPI_FMT_USG);
    gcry_sexp_release(item);
    if (!mpi) {
        fprintf(stderr, "Invalid S-expression MPI: %s\n", name);
        exit(1);
    }
    return mpi;
}

static uint64_t tsc_start(unsigned int *core)
{
    unsigned int eax, ebx, ecx, edx;
    __cpuid(0, eax, ebx, ecx, edx);
    _mm_lfence();
    uint64_t ticks = __rdtscp(core);
    _mm_lfence();
    return ticks;
}

static uint64_t tsc_stop(unsigned int *core)
{
    _mm_lfence();
    uint64_t ticks = __rdtscp(core);
    _mm_lfence();
    unsigned int eax, ebx, ecx, edx;
    __cpuid(0, eax, ebx, ecx, edx);
    return ticks;
}

static gcry_sexp_t digest_sexp(const unsigned char bytes[32])
{
    gcry_mpi_t value = NULL;
    gcry_sexp_t data = NULL;
    gcry_error_t err = gcry_mpi_scan(&value, GCRYMPI_FMT_USG, bytes, 32, NULL);
    if (err)
        fail("Hash MPI", err);
    err = gcry_sexp_build(&data, NULL, "(data (flags raw) (value %m))", value);
    gcry_mpi_release(value);
    if (err)
        fail("Hash S-expression", err);
    return data;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s N private-path public-path csv-path\n", argv[0]);
        return 2;
    }
    errno = 0;
    char *end = NULL;
    unsigned long count = strtoul(argv[1], &end, 10);
    if (errno || !end || *end || !count || count > 2000000UL) {
        fprintf(stderr, "N must be between 1 and 2000000\n");
        return 2;
    }
    if (!gcry_check_version(GCRYPT_VERSION)) {
        fprintf(stderr, "libgcrypt runtime version mismatch\n");
        return 1;
    }
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    gcry_sexp_t spec = NULL, key = NULL, priv = NULL, pub = NULL;
    gcry_error_t err = gcry_sexp_build(&spec, NULL,
                                      "(genkey (ecc (curve \"NIST P-256\")))");
    if (err)
        fail("Key specification", err);
    err = gcry_pk_genkey(&key, spec);
    gcry_sexp_release(spec);
    if (err)
        fail("Key generation", err);
    priv = gcry_sexp_find_token(key, "private-key", 0);
    pub = gcry_sexp_find_token(key, "public-key", 0);
    gcry_sexp_release(key);
    if (!priv || !pub) {
        fprintf(stderr, "Generated key is incomplete\n");
        return 1;
    }

    gcry_mpi_t d = sexp_mpi(priv, "d");
    char d_hex[65];
    mpi_hex(d, d_hex);
    gcry_mpi_release(d);
    FILE *sealed = fopen(argv[2], "wx");
    if (!sealed) {
        perror("Open private key file");
        return 1;
    }
    fprintf(sealed, "%s\n", d_hex);
    if (fclose(sealed)) {
        perror("Write private key file");
        return 1;
    }
    memset(d_hex, 0, sizeof(d_hex));

    gcry_sexp_t q_item = gcry_sexp_find_token(pub, "q", 0);
    size_t q_len = 0;
    const char *q = q_item ? gcry_sexp_nth_data(q_item, 1, &q_len) : NULL;
    if (!q || q_len != 65 || (unsigned char)q[0] != 4) {
        fprintf(stderr, "Generated public point has unexpected encoding\n");
        return 1;
    }
    char q_hex[131];
    hex_encode((const unsigned char *)q, q_len, q_hex);
    FILE *public_file = fopen(argv[3], "wx");
    if (!public_file) {
        perror("Open public key file");
        return 1;
    }
    fprintf(public_file, "%s\n", q_hex);
    if (fclose(public_file)) {
        perror("Write public key file");
        return 1;
    }
    gcry_sexp_release(q_item);

    FILE *csv = fopen(argv[4], "wx");
    if (!csv) {
        perror("Open signature CSV");
        return 1;
    }
    setvbuf(csv, NULL, _IOFBF, 1 << 20);
    fputs("hash,r,s,cycles,core_start,core_end\n", csv);

    unsigned char *hashes = malloc((size_t)count * 32);
    if (!hashes) {
        perror("Allocate message hashes");
        return 1;
    }
    gcry_randomize(hashes, (size_t)count * 32, GCRY_WEAK_RANDOM);

    gcry_sexp_t warm_data = digest_sexp(hashes);
    for (unsigned int i = 0; i < 2000; i++) {
        gcry_sexp_t sig = NULL;
        err = gcry_pk_sign(&sig, warm_data, priv);
        if (err)
            fail("Warm-up signature", err);
        if (i == 0 && (err = gcry_pk_verify(sig, warm_data, pub)))
            fail("Warm-up verification", err);
        gcry_sexp_release(sig);
    }
    gcry_sexp_release(warm_data);

    struct timespec wall_start, wall_end;
    clock_gettime(CLOCK_MONOTONIC, &wall_start);
    unsigned long migrated = 0;
    for (unsigned long i = 0; i < count; i++) {
        const unsigned char *hash = hashes + 32 * i;
        gcry_sexp_t data = digest_sexp(hash);
        gcry_sexp_t sig = NULL;
        unsigned int core_start, core_end;
        uint64_t before = tsc_start(&core_start);
        err = gcry_pk_sign(&sig, data, priv);
        uint64_t after = tsc_stop(&core_end);
        if (err)
            fail("Signature", err);
        if (core_start != core_end)
            migrated++;

        gcry_mpi_t r = sexp_mpi(sig, "r");
        gcry_mpi_t s = sexp_mpi(sig, "s");
        char hash_hex[65], r_hex[65], s_hex[65];
        hex_encode(hash, 32, hash_hex);
        mpi_hex(r, r_hex);
        mpi_hex(s, s_hex);
        fprintf(csv, "%s,%s,%s,%" PRIu64 ",%u,%u\n",
                hash_hex, r_hex, s_hex, after - before, core_start, core_end);
        gcry_mpi_release(r);
        gcry_mpi_release(s);
        gcry_sexp_release(sig);
        gcry_sexp_release(data);
    }
    clock_gettime(CLOCK_MONOTONIC, &wall_end);

    if (fclose(csv)) {
        perror("Write signature CSV");
        return 1;
    }
    double seconds = (double)(wall_end.tv_sec - wall_start.tv_sec) +
                     (double)(wall_end.tv_nsec - wall_start.tv_nsec) / 1e9;
    printf("version=%s curve=NIST_P-256 signatures=%lu migrated=%lu elapsed_s=%.3f\n",
           gcry_check_version(NULL), count, migrated, seconds);
    free(hashes);
    gcry_sexp_release(pub);
    gcry_sexp_release(priv);
    return 0;
}
