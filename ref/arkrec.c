/*
 * arkrec.c - paperark PA1 reference decoder. C89, libc only:
 *     cc arkrec.c -o arkrec
 *
 * Recovers a paperark document from scanned QR text lines WITHOUT the
 * paperark binary. Input: text files (or stdin), one scanned line per
 * QR code, any order, duplicates and junk tolerated. Usage:
 *
 *     arkrec OUTPUT [LINES.TXT ...]
 * Exit: 0 = OUTPUT written; 1 = fatal (no, too few, or inconsistent
 *     shards - the message names what is missing); 2 = usage error.
 *
 * Pipeline: case-fold -> find "PA1:" magic -> parse header -> Base32
 * decode -> CRC-32 gate (over the canonical header prefix AND payload,
 * so a mangled index is detected too) -> dedup -> per-group
 * Reed-Solomon erasure decode over GF(256) -> truncate to the length
 * in the metadata shard -> write OUTPUT.
 *
 * Afterwards verify with standard tools (also on the backup cover):
 *     sha256sum OUTPUT  - must match the cover; first 8 hex = DOCID
 *     7z x OUTPUT       - only if the cover says it is a 7z container
 *
 * Format constants (must match the printed specification):
 *     Line:
 *       PA1:<DOCID>:G<GRP>.<NGRP>:<D|P|M><IDX>.<CNT>:<CRC32>:<B32-PAYLOAD>
 *       e.g. PA1:51EA1783:G01.02:D003.129:1A2B3C4D:KRUGKIDROVUWG...
 *         A document is up to 99 independent Reed-Solomon groups of
 *         <= 255 shards each; IDX.CNT count within the group. TYPE is
 *         D data, P parity, or M = group 1 data slot 1, the metadata
 *         block (M is an ordinary data shard for RS). File content is
 *         the D shards: group 1 data 2..K1, then group 2 1..K2, etc.
 *     CRC-32: IEEE 802.3 polynomial (same as gzip/zip) over the
 *         canonically rebuilt prefix
 *         "PA1:<DOCID>:G<GRP>.<NGRP>:<T><IDX>.<CNT>:" (GRP zero-padded
 *         to the width of NGRP, IDX to the width of CNT) plus payload.
 *     RS: per group, systematic Vandermonde over GF(256), polynomial
 *         0x11D generator 2: build V[r][c] = r^c (n rows, k cols),
 *         multiply by the inverse of its top k x k square; rows
 *         0..k-1 carry data unchanged, the rest are parity. ANY k
 *         CRC-valid shards of a group recover that group.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXG   99    /* max groups per document */
#define MAXSH  255   /* max shards per group (GF(256) systematic limit) */
#define MAXPAY 1024  /* max payload bytes per shard */

struct group {
    int k, m;                   /* CNT fields seen for D and P shards */
    unsigned char *data[MAXSH]; /* by position: 0..k-1 data, then parity */
    unsigned char *par[MAXSH];
};
static struct group grp[MAXG + 1];
static int ngrp = 0;
static char docid[9];
static int psize = 0;
static long accepted = 0, rejected = 0;

/* ---------- GF(256) ---------- */
static unsigned char gexp[512], glog[256];

static void gf_init(void)
{
    int i, x = 1;
    for (i = 0; i < 255; i++) {
        gexp[i] = (unsigned char)x;
        glog[x] = (unsigned char)i;
        x <<= 1;
        if (x & 0x100)
            x ^= 0x11d;
    }
    for (i = 255; i < 512; i++)
        gexp[i] = gexp[i - 255];
}

static unsigned char gmul(unsigned char a, unsigned char b)
{
    if (!a || !b)
        return 0;
    return gexp[glog[a] + glog[b]];
}

static unsigned char gpow(unsigned char a, int n)
{
    if (n == 0)
        return 1;
    if (a == 0)
        return 0;
    return gexp[(glog[a] * n) % 255];
}

/* ---------- CRC-32 (IEEE, bitwise) ---------- */
static unsigned long crc_update(unsigned long crc,
                                const unsigned char *p, int n)
{
    int i, b;
    for (i = 0; i < n; i++) {
        crc ^= p[i];
        for (b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xedb88320UL & (0UL - (crc & 1)));
    }
    return crc;
}

/* ---------- Base32 (RFC 4648, no padding) ---------- */
static int b32val(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= '2' && c <= '7')
        return c - '2' + 26;
    return -1;
}

static int b32decode(const char *s, unsigned char *out, int max)
{
    int n = 0, bits = 0;
    unsigned long acc = 0;
    for (; *s; s++) {
        int v = b32val(*s);
        if (v < 0)
            return -1;
        acc = (acc << 5) | (unsigned long)v;
        bits += 5;
        if (bits >= 8) {
            if (n >= max)
                return -1;
            out[n++] = (unsigned char)(acc >> (bits - 8));
            bits -= 8;
        }
    }
    return n;
}

/* ---------- shard line parsing ---------- */
static int digits(int n)
{
    int d = 1;
    while (n >= 10) {
        n /= 10;
        d++;
    }
    return d;
}

static void parse_line(char *ln)
{
    char *p, *f[6];
    unsigned char pay[MAXPAY];
    char prefix[80];
    unsigned long want, got;
    unsigned char **slot;
    int i, g, ng, idx, cnt, plen, typ;

    for (p = ln; *p; p++)
        if (*p >= 'a' && *p <= 'z')
            *p -= 32;
    i = (int)strlen(ln);
    while (i > 0) {
        char c = ln[i - 1];
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t')
            break;
        ln[--i] = 0;
    }
    p = strstr(ln, "PA1:");
    if (!p)
        return;                       /* junk line */
    for (i = 0; i < 6; i++) {         /* split 6 colon fields */
        f[i] = p;
        p = strchr(p, ':');
        if (i < 5) {
            if (!p)
                goto bad;
            *p++ = 0;
        }
    }
    if (strlen(f[1]) != 8)
        goto bad;
    if (sscanf(f[2], "G%d.%d", &g, &ng) != 2 ||
        g < 1 || g > ng || ng > MAXG)
        goto bad;
    typ = f[3][0];
    if ((typ != 'D' && typ != 'P' && typ != 'M') ||
        sscanf(f[3] + 1, "%d.%d", &idx, &cnt) != 2)
        goto bad;
    if (idx < 1 || idx > cnt || cnt > MAXSH ||
        sscanf(f[4], "%8lX", &want) != 1 || strlen(f[4]) != 8)
        goto bad;
    plen = b32decode(f[5], pay, MAXPAY);
    if (plen <= 0)
        goto bad;
    sprintf(prefix, "PA1:%s:G%0*d.%d:%c%0*d.%d:",
            f[1], digits(ng), g, ng, typ, digits(cnt), idx, cnt);
    got = crc_update(0xffffffffUL, (unsigned char *)prefix,
                     (int)strlen(prefix));
    got = crc_update(got, pay, plen) ^ 0xffffffffUL;
    if (got != want)
        goto bad;

    if (!docid[0])
        strcpy(docid, f[1]);
    else if (strcmp(docid, f[1])) {
        fprintf(stderr, "skip: other document %s (this run restores %s)\n",
                f[1], docid);
        return;
    }
    if (!ngrp)
        ngrp = ng;
    else if (ng != ngrp)
        goto bad;
    if (psize == 0)
        psize = plen;
    else if (plen != psize)
        goto bad;
    if (typ == 'D' || typ == 'M') { /* M = data slot 1 of group 1 */
        if (grp[g].k && cnt != grp[g].k)
            goto bad;
        grp[g].k = cnt;
        slot = &grp[g].data[idx - 1];
    } else {
        if (grp[g].m && cnt != grp[g].m)
            goto bad;
        grp[g].m = cnt;
        slot = &grp[g].par[idx - 1];
    }
    if (!*slot) {
        *slot = (unsigned char *)malloc((size_t)plen);
        if (!*slot) {
            fprintf(stderr, "FATAL: out of memory\n");
            exit(1);
        }
        memcpy(*slot, pay, (size_t)plen);
    }
    accepted++;
    return;
bad:
    rejected++;
}

/* ----- RS: systematic Vandermonde (klauspost/Backblaze) ----- */
static unsigned char vm[MAXSH][MAXSH], inv[MAXSH][MAXSH];
static unsigned char sysm[MAXSH][MAXSH], am[MAXSH][MAXSH];

/* invert k x k src into dst (Gauss-Jordan, pivot); 1 on success */
static int minvert(unsigned char src[MAXSH][MAXSH],
                   unsigned char dst[MAXSH][MAXSH], int k)
{
    int r, c, t;
    for (r = 0; r < k; r++)
        for (c = 0; c < k; c++) {
            vm[r][c] = src[r][c];     /* work copy reuses vm */
            dst[r][c] = (r == c);
        }
    for (c = 0; c < k; c++) {
        if (!vm[c][c]) {
            for (r = c + 1; r < k && !vm[r][c]; r++)
                ;
            if (r == k)
                return 0;
            for (t = 0; t < k; t++) {
                unsigned char x = vm[c][t];
                vm[c][t] = vm[r][t];
                vm[r][t] = x;
                x = dst[c][t];
                dst[c][t] = dst[r][t];
                dst[r][t] = x;
            }
        }
        {
            unsigned char piv = gexp[255 - glog[vm[c][c]]]; /* 1/pivot */
            for (t = 0; t < k; t++) {
                vm[c][t] = gmul(vm[c][t], piv);
                dst[c][t] = gmul(dst[c][t], piv);
            }
        }
        for (r = 0; r < k; r++) {
            unsigned char x = vm[r][c];
            if (r == c || !x)
                continue;
            for (t = 0; t < k; t++) {
                vm[r][t] ^= gmul(x, vm[c][t]);
                dst[r][t] ^= gmul(x, dst[c][t]);
            }
        }
    }
    return 1;
}

/* build the n x k systematic matrix into sysm */
static int build_sysm(int k, int n)
{
    int r, c, t;
    for (r = 0; r < k; r++)
        for (c = 0; c < k; c++)
            am[r][c] = gpow((unsigned char)r, c); /* Vandermonde top */
    if (!minvert(am, inv, k))
        return 0;
    for (r = 0; r < n; r++)
        for (c = 0; c < k; c++) {
            unsigned char s2 = 0;
            for (t = 0; t < k; t++)
                s2 ^= gmul(gpow((unsigned char)r, t), inv[t][c]);
            sysm[r][c] = s2;
        }
    return 1;
}

static int reconstruct_group(int g)
{
    struct group *G = &grp[g];
    int avail[MAXSH], na = 0, i, c, b, n;
    if (!G->k) {
        fprintf(stderr, "FATAL: group %d of %d: no data shards seen\n",
                g, ngrp);
        return 0;
    }
    n = G->k + G->m;
    for (i = 0; i < G->k && na < G->k; i++)
        if (G->data[i])
            avail[na++] = i;
    for (i = 0; i < G->m && na < G->k; i++)
        if (G->par[i])
            avail[na++] = G->k + i;
    if (na < G->k) {
        fprintf(stderr,
                "FATAL: group %d: only %d of %d required shards."
                " Missing data:", g, na, G->k);
        for (i = 0; i < G->k; i++)
            if (!G->data[i]) {
                char t = (g == 1 && i == 0) ? 'M' : 'D';
                fprintf(stderr, " %c%d", t, i + 1);
            }
        fprintf(stderr,
                "\nscan more codes (any %d of this group's"
                " %d codes suffice)\n", G->k, n);
        return 0;
    }
    if (!build_sysm(G->k, n))
        return 0;
    for (i = 0; i < G->k; i++)
        for (c = 0; c < G->k; c++)
            am[i][c] = sysm[avail[i]][c];
    if (!minvert(am, inv, G->k)) {
        fprintf(stderr, "FATAL: group %d: singular decode matrix\n", g);
        return 0;
    }
    for (i = 0; i < G->k; i++) {
        unsigned char *out;
        if (G->data[i])
            continue;
        out = (unsigned char *)malloc((size_t)psize);
        if (!out) {
            fprintf(stderr, "FATAL: out of memory\n");
            exit(1);
        }
        for (b = 0; b < psize; b++) {
            unsigned char s2 = 0;
            for (c = 0; c < G->k; c++) {
                unsigned char *src = avail[c] < G->k
                    ? G->data[avail[c]]
                    : G->par[avail[c] - G->k];
                s2 ^= gmul(inv[i][c], src[b]);
            }
            out[b] = s2;
        }
        G->data[i] = out;
        fprintf(stderr, "recovered G%d D%d via parity\n", g, i + 1);
    }
    return 1;
}

/* ---------- metadata (group 1, data shard 1) ---------- */
static long meta_len(char *sha, char *container)
{
    long len = -1;
    char *p = (char *)grp[1].data[0];
    int i;
    sha[0] = container[0] = 0;
    p[psize - 1] = 0;   /* ensure termination */
    for (i = 0; i < psize - 1; i++)
        if (!p[i])
            break;      /* zero padding reached */
    for (; p < (char *)grp[1].data[0] + i;) {
        if (!strncmp(p, "LEN ", 4))
            len = atol(p + 4);
        else if (!strncmp(p, "SHA256 ", 7))
            sscanf(p + 7, "%64s", sha);
        else if (!strncmp(p, "CONTAINER ", 10))
            sscanf(p + 10, "%31s", container);
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return len;
}

int main(int argc, char **argv)
{
    char ln[8192], sha[80], container[32];
    long len;
    int i, g;
    FILE *out;

    if (argc < 2) {
        fprintf(stderr,
                "usage: arkrec OUTPUT [LINES.TXT ...]"
                "   (no files: read stdin)\n");
        return 2;
    }
    gf_init();
    if (argc == 2) {
        while (fgets(ln, sizeof ln, stdin))
            parse_line(ln);
    } else {
        for (i = 2; i < argc; i++) {
            FILE *f = fopen(argv[i], "r");
            if (!f) {
                perror(argv[i]);
                return 1;
            }
            while (fgets(ln, sizeof ln, f))
                parse_line(ln);
            fclose(f);
        }
    }
    fprintf(stderr, "%ld lines accepted, %ld rejected (bad CRC/format)\n",
            accepted, rejected);
    if (!ngrp || !grp[1].k) {
        fprintf(stderr, "FATAL: no valid shard lines found\n");
        return 1;
    }
    for (g = 1; g <= ngrp; g++)
        if (!reconstruct_group(g))
            return 1;
    len = meta_len(sha, container);
    if (len < 0) {
        fprintf(stderr, "FATAL: bad metadata shard (LEN missing)\n");
        return 1;
    }
    out = fopen(argv[1], "wb");
    if (!out) {
        perror(argv[1]);
        return 1;
    }
    for (g = 1; g <= ngrp && len > 0; g++) {
        int start = (g == 1) ? 1 : 0;   /* skip the metadata shard */
        for (i = start; i < grp[g].k && len > 0; i++) {
            int chunk = len < psize ? (int)len : psize;
            fwrite(grp[g].data[i], 1, (size_t)chunk, out);
            len -= chunk;
        }
    }
    fclose(out);
    if (len > 0) {
        fprintf(stderr,
                "FATAL: ran out of data %ld bytes early -"
                " inconsistent metadata\n", len);
        return 1;
    }
    fprintf(stderr,
            "\n%s written (document %s)\n"
            "now verify and unpack with standard tools:\n",
            argv[1], docid);
    fprintf(stderr, "  sha256sum %s\n", argv[1]);
    if (sha[0])
        fprintf(stderr, "  expected: %s\n", sha);
    fprintf(stderr,
            "  (first 8 hex chars must equal the DOCID %s"
            " printed on every page)\n", docid);
    if (!strcmp(container, "7z-aes256"))
        fprintf(stderr,
                "  content is an encrypted 7z archive: 7z x %s\n",
                argv[1]);
    return 0;
}
