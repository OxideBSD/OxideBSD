/*
 * dnsfuzz: a seeded mutation fuzzer for musl's DNS reply parsing (src/network: __dns_parse,
 * __dn_expand, ns_initparse/ns_parserr/ns_name_uncompress, dn_skipname), the code getaddrinfo()
 * runs on a reply from the network. Built with ASan and UBSan by tools/hostfuzz/dns/run.sh against
 * the musl headers and sources in external/mit/musl; the rest comes from the host's libc.
 *
 *   dnsfuzz [iterations] [seed]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <resolv.h>
#include <arpa/nameser.h>

int __dns_parse(const unsigned char *r, int rlen, int (*callback)(void *, int, const void *, int, const void *, int), void *ctx);
int __dn_expand(const unsigned char *base, const unsigned char *end, const unsigned char *src, char *dest, int space);

/* musl's errno is a hidden symbol the host libc doesn't have. */
int *___errno_location(void)
{
	static int e;
	return &e;
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint64_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}
static size_t below(size_t n) { return n ? next() % n : 0; }

/* What lookup_name.c's callback does with each record. */
struct ctx { char canon[256]; unsigned char addrs[48][16]; int cnt; int rrtype; };
static int cb(void *c, int rr, const void *data, int len, const void *packet, int plen)
{
	char tmp[256];
	struct ctx *ctx = c;
	if (rr == 5) {
		if (__dn_expand(packet, (const unsigned char *)packet + plen, data, tmp, sizeof tmp) > 0)
			strcpy(ctx->canon, tmp);
		return 0;
	}
	if (ctx->cnt >= 48 || rr != ctx->rrtype) return 0;
	if (rr == 1 && len != 4) return -1;
	if (rr == 28 && len != 16) return -1;
	memcpy(ctx->addrs[ctx->cnt++], data, len);
	return 0;
}

static void exercise(const unsigned char *p, int n)
{
	struct ctx c;
	for (int t = 1; t <= 28; t += 27) {
		memset(&c, 0, sizeof c);
		c.rrtype = t;
		__dns_parse(p, n, cb, &c);
	}
	char name[1025];
	for (int off = 0; off < n && off < 80; off++)
		__dn_expand(p, p + n, p + off, name, sizeof name);
	__dn_expand(p, p + n, p + (n ? n - 1 : 0), name, 8);
	dn_skipname(p, p + n);
	ns_msg h;
	if (ns_initparse(p, n, &h) == 0) {
		for (int s = 0; s < ns_s_max; s++)
			for (int i = 0; i < ns_msg_count(h, s) && i < 64; i++) {
				ns_rr rr;
				ns_parserr(&h, s, i, &rr);
			}
	}
	/* A parse that stops early, then a section read past what exists. */
	if (ns_initparse(p, n, &h) == 0) {
		ns_rr rr;
		ns_parserr(&h, ns_s_an, 1000, &rr);
	}
}

static int pack_name(unsigned char *o, const char *n)
{
	int len = 0;
	while (*n) {
		const char *dot = strchr(n, '.');
		int l = dot ? (int)(dot - n) : (int)strlen(n);
		o[len++] = l;
		memcpy(o + len, n, l);
		len += l;
		n += l + (dot != NULL);
	}
	o[len++] = 0;
	return len;
}

static int seed_reply(unsigned char *o, int kind)
{
	int n = 12;
	memset(o, 0, 12);
	o[0] = 0x12; o[1] = 0x34; o[2] = 0x81; o[3] = 0x80;
	o[5] = 1;
	o[7] = kind == 2 ? 3 : 1;
	n += pack_name(o + n, "www.example.com");
	o[n++] = 0; o[n++] = kind == 1 ? 28 : 1; o[n++] = 0; o[n++] = 1;
	int answers = kind == 2 ? 3 : 1;
	for (int i = 0; i < answers; i++) {
		o[n++] = 0xc0; o[n++] = 12;
		int type = kind == 2 && i == 0 ? 5 : kind == 1 ? 28 : 1;
		o[n++] = 0; o[n++] = type; o[n++] = 0; o[n++] = 1;
		o[n++] = 0; o[n++] = 0; o[n++] = 1; o[n++] = 0;
		if (type == 5) {
			int l = pack_name(o + n + 2, "host.example.org");
			o[n++] = 0; o[n++] = l; n += l;
		} else {
			int l = type == 28 ? 16 : 4;
			o[n++] = 0; o[n++] = l;
			for (int k = 0; k < l; k++) o[n++] = k + 1;
		}
	}
	return n;
}

int main(int argc, char **argv)
{
	long iters = argc > 1 ? atol(argv[1]) : 200000;
	if (argc > 2) rng = strtoull(argv[2], 0, 0) | 1;
	static unsigned char seeds[3][600];
	int slen[3];
	for (int k = 0; k < 3; k++) slen[k] = seed_reply(seeds[k], k);
	static const unsigned char interesting[] = { 0, 1, 0x7f, 0x80, 0xbf, 0xc0, 0xff, 0x3f, 12, 28, 5 };
	for (long it = 0; it < iters; it++) {
		unsigned char buf[600];
		int k = below(3), n = slen[k];
		memcpy(buf, seeds[k], n);
		for (int m = 1 + below(6); m--;) {
			switch (below(6)) {
			case 0: buf[below(n)] ^= 1 << below(8); break;
			case 1: buf[below(n)] = next(); break;
			case 2: buf[below(n)] = interesting[below(sizeof interesting)]; break;
			case 3: if (n > 1) n -= 1 + below(n < 20 ? n - 1 : 20); break;
			case 4: { size_t at = below(n); size_t l = 1 + below(16); if (n + l < sizeof buf) { memmove(buf + at + l, buf + at, n - at); for (size_t q = 0; q < l; q++) buf[at + q] = next(); n += l; } break; }
			case 5: { size_t a = below(n), b = below(n); buf[a] = buf[b]; buf[a + (a + 1 < (size_t)n)] = 0xc0; break; }
			}
		}
		/* Exactly n bytes on the heap, so ASan sees any read past the end. */
		unsigned char *exact = malloc(n ? n : 1);
		memcpy(exact, buf, n);
		exercise(exact, n);
		free(exact);
	}
	dprintf(1, "dnsfuzz: %ld inputs, no crash\n", iters);
	return 0;
}
