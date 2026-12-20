#include <gcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int nibble(char digit)
{
    if (digit >= '0' && digit <= '9')
        return digit - '0';
    if (digit >= 'a' && digit <= 'f')
        return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F')
        return digit - 'A' + 10;
    return -1;
}

static int decode(const char *hex, unsigned char *bytes, size_t count)
{
    if (strlen(hex) != 2 * count)
        return 0;
    for (size_t i = 0; i < count; i++) {
        int high = nibble(hex[2 * i]);
        int low = nibble(hex[2 * i + 1]);
        if (high < 0 || low < 0)
            return 0;
        bytes[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s public-path csv-path\n", argv[0]);
        return 2;
    }
    if (!gcry_check_version(GCRYPT_VERSION)) {
        fprintf(stderr, "libgcrypt runtime version mismatch\n");
        return 1;
    }
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    FILE *key_file = fopen(argv[1], "r");
    if (!key_file) {
        perror("Open public key");
        return 1;
    }
    char q_hex[132];
    if (!fgets(q_hex, sizeof(q_hex), key_file)) {
        fprintf(stderr, "Empty public key\n");
        return 1;
    }
    fclose(key_file);
    q_hex[strcspn(q_hex, "\r\n")] = 0;
    if (strlen(q_hex) != 130) {
        fprintf(stderr, "Invalid public key length\n");
        return 1;
    }
    char expression[256];
    snprintf(expression, sizeof(expression),
             "(public-key (ecc (curve \"NIST P-256\") (q #%s#)))", q_hex);
    gcry_sexp_t pub = NULL;
    if (gcry_sexp_new(&pub, expression, 0, 1)) {
        fprintf(stderr, "Invalid public key S-expression\n");
        return 1;
    }

    FILE *source = fopen(argv[2], "r");
    if (!source) {
        perror("Open signatures");
        return 1;
    }
    char line[512];
    if (!fgets(line, sizeof(line), source)) {
        fprintf(stderr, "Empty signature CSV\n");
        return 1;
    }
    unsigned long checked = 0;
    while (fgets(line, sizeof(line), source)) {
        char *hash_hex = strtok(line, ",\r\n");
        char *r_hex = strtok(NULL, ",\r\n");
        char *s_hex = strtok(NULL, ",\r\n");
        unsigned char hash[32], r_bytes[32], s_bytes[32];
        if (!hash_hex || !r_hex || !s_hex ||
            !decode(hash_hex, hash, sizeof(hash)) ||
            !decode(r_hex, r_bytes, sizeof(r_bytes)) ||
            !decode(s_hex, s_bytes, sizeof(s_bytes))) {
            fprintf(stderr, "Malformed signature row %lu\n", checked + 1);
            return 1;
        }
        gcry_mpi_t z = NULL, r = NULL, s = NULL;
        gcry_sexp_t data = NULL, sig = NULL;
        if (gcry_mpi_scan(&z, GCRYMPI_FMT_USG, hash, 32, NULL) ||
            gcry_mpi_scan(&r, GCRYMPI_FMT_USG, r_bytes, 32, NULL) ||
            gcry_mpi_scan(&s, GCRYMPI_FMT_USG, s_bytes, 32, NULL) ||
            gcry_sexp_build(&data, NULL, "(data (flags raw) (value %m))", z) ||
            gcry_sexp_build(&sig, NULL, "(sig-val (ecdsa (r %m) (s %m)))", r, s)) {
            fprintf(stderr, "Invalid signature row %lu\n", checked + 1);
            return 1;
        }
        gcry_error_t err = gcry_pk_verify(sig, data, pub);
        gcry_sexp_release(sig);
        gcry_sexp_release(data);
        gcry_mpi_release(s);
        gcry_mpi_release(r);
        gcry_mpi_release(z);
        if (err) {
            fprintf(stderr, "Verification failed at row %lu: %s\n",
                    checked + 1, gcry_strerror(err));
            return 1;
        }
        checked++;
    }
    fclose(source);
    gcry_sexp_release(pub);
    printf("version=%s checked=%lu pass=%lu\n",
           gcry_check_version(NULL), checked, checked);
    return 0;
}
