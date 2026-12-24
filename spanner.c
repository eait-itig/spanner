/* */

/*
 * Copyright (c) 2025 The University of Queensland
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/queue.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include <err.h>

#include <net/if.h>
#include <net/bpf.h>

#include <pcap.h>

#include "spanner.h"

#ifndef nitems
#define nitems(_a) (sizeof((_a)) / sizeof((_a)[0]))
#endif

#define _DEV_BPF	"/dev/bpf"
#define SPANNER_CONF	"/etc/spanner.conf"

static int		 args2string(struct string *, int, char **);

static void		 filter_compile(struct bpf_program *, int, int,
			     const char *);

static struct spanner_iface *
			 iface_match(struct spanner_config *,
			     uid_t, gid_t, const gid_t *, int,
			     const char *);

static int		 bpf_open(void);
static int		 bpf_getbuflen(int);
static int		 bpf_setbuflen(int, int);
static void		 bpf_setif(int, const char *);
static int		 bpf_setf(int, struct bpf_program *);
static int		 bpf_dirfilt(int, unsigned int);
static int		 bpf_promisc(int);
static int		 bpf_setdlt(int, int);
static int		 bpf_getdlt(int);
static int		 bpf_wtimeout(int, int);
static int		 bpf_wfilter(int);
static int		 bpf_lock(int);

static void		 bpf_dispatch(int, const char *, int, int, int);

__dead static void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-pP] [-y datalinktype] "
	    "-i if0 [expression]\n", __progname);

	exit(1);
}

int
main(int argc, char *argv[])
{
	const char *ifname = NULL;
	const char *dltname = NULL;
	int dlt = -1;
	int promisc = -1;
	struct string filter = { NULL, 0 };
	struct bpf_program bf = { .bf_len = 0, .bf_insns = NULL };
	struct bpf_insn insns[] = { { BPF_RET, 0, 0, -1 } };
	int snaplen = 2048;
	int waitms = 1000;
	int buflen = -1;
	unsigned int dir = 0;

	int ch;
	int bpfd;
	const char *errstr;
	struct spanner_config *c;
	char *iffilter = NULL;

	uid_t ruid, euid, suid;
	gid_t gid;
	gid_t *gidset;
	int gidsetlen;

	if (getresuid(&ruid, &euid, &suid) == -1)
		err(1, "getresuid");

	if (setresuid(-1, ruid, -1) == -1)
		err(1, "setresuid lower euid");

	gid = getgid();

	gidset = calloc(NGROUPS_MAX, sizeof(*gidset));
	if (gidset == NULL)
		err(1, NULL);

	gidsetlen = getgroups(NGROUPS_MAX, gidset);
	if (gidsetlen == -1)
		err(1, "getgroups(%d)", NGROUPS_MAX);

	while ((ch = getopt(argc, argv, "b:D:i:pPs:y:w:")) != -1) {
		switch (ch) {
		case 'b':
			buflen = strtonum(optarg, 4096, 4 << 20, &errstr);
			if (errstr != NULL)
				errx(1, "buflen: %s", errstr);
			break;
		case 'D':
			if (strcmp(optarg, "in") == 0)
				dir = BPF_DIRECTION_OUT;
			else if (strcmp(optarg, "out") == 0)
				dir = BPF_DIRECTION_IN;
			else
				errx(1, "direction: invalid");
			break;
		case 'i':
			ifname = optarg;
			break;
		case 'p':
			promisc = 0;
			break;
		case 'P':
			promisc = 1;
			break;
		case 's':
			snaplen = strtonum(optarg, 16, 2 << 20, &errstr);
			if (errstr != NULL)
				errx(1, "snaplen: %s", errstr);
		case 'y':
			dlt = pcap_datalink_name_to_val(dltname);
			if (dlt == -1)
				errx(1, "%s: unknown datalink type", optarg);
			dltname = optarg;
			break;
		case 'w':
			waitms = strtonum(optarg, 10, 300000, &errstr);
			if (errstr != NULL)
				errx(1, "wait ms: %s", errstr);
			break;
		default:
			usage();
			/* NOTREACHED */
		}
	}

	argc -= optind;
	argv += optind;

	if (ifname == NULL)
		usage();

	switch (argc) {
	case 0:
		/* no filter */
		break;
	case 1:
		filter.buf = argv[0];
		filter.len = strlen(filter.buf);
		break;
	default:
		if (args2string(&filter, argc, argv) == -1)
			err(1, "filter concat");
		break;
	}

	if (setresuid(-1, euid, -1) == -1)
		err(1, "setresuid raise euid");

	c = parse_config(SPANNER_CONF);
	if (c == NULL)
		return (1);

	bpfd = bpf_open();

	if (setresuid(-1, ruid, ruid) == -1)
		err(1, "setresuid drop");

	if (ruid != 0) {
		struct spanner_iface *iface;

		iface = iface_match(c, ruid, gid, gidset, gidsetlen, ifname);
		if (iface == NULL)
			errc(1, ENXIO, "%s", ifname);

		if (iface->i_filter != NULL) {
			/* move the filter here before clearing the config */
			iffilter = iface->i_filter;
			iface->i_filter = NULL;
		}

		clear_config(c);
	}

	if (buflen == -1) {
		buflen = bpf_getbuflen(bpfd);
		if (buflen == -1)
			err(1, "%s: get buflen", _DEV_BPF);
	} else {
		buflen = bpf_setbuflen(bpfd, buflen);
		if (buflen == -1)
			err(1, "%s: set buflen", _DEV_BPF);
	}

	bpf_setif(bpfd, ifname);

	if (dlt != -1) {
		if (bpf_setdlt(bpfd, dlt) == -1)
			err(1, "%s: set dlt %s", ifname, dltname);
	} else {
		dlt = bpf_getdlt(bpfd);
		if (dlt == -1)
			err(1, "%s: get dlt", ifname);

		dltname = pcap_datalink_val_to_name(dlt);
		if (dltname == NULL)
			dltname = "(dlt-unknown)";
	}

	if (iffilter != NULL && filter.buf != NULL) {
		char *expr;

		filter_compile(&bf, dlt, snaplen, iffilter);
		pcap_freecode(&bf);
		filter_compile(&bf, dlt, snaplen, filter.buf);
		pcap_freecode(&bf);

		if (asprintf(&expr, "(%s) and (%s)",
		    iffilter, filter.buf) == -1)
			errx(1, "filter concat");

		filter_compile(&bf, dlt, snaplen, expr);
		free(expr);
	} else if (iffilter != NULL) {
		filter_compile(&bf, dlt, snaplen, iffilter);
	} else if (filter.buf != NULL) {
		filter_compile(&bf, dlt, snaplen, filter.buf);
	} else {
		insns[0].k = snaplen;
		bf.bf_insns = insns;
		bf.bf_len = nitems(insns);
	}

	if (bpf_setf(bpfd, &bf) == -1)
		err(1, "%s: set filter", ifname);
	if (bf.bf_insns != insns)
		pcap_freecode(&bf);

	if (dir != 0 && bpf_dirfilt(bpfd, dir) == -1)
		err(1, "%s: set direction filter", ifname);

	if (promisc == 1 && bpf_promisc(bpfd) == -1)
		err(1, "%s: promisc", ifname);

	if (bpf_wtimeout(bpfd, waitms) == -1)
		err(1, "%s: set wait timeout %d ms", ifname, waitms);

	if (bpf_wfilter(bpfd) == -1)
		err(1, "%s: bpf write filter", ifname);

	if (bpf_lock(bpfd) == -1)
		err(1, "%s: bpf lock", ifname);

	bpf_dispatch(bpfd, ifname, dlt, snaplen, buflen);

	return (0);
}

static void
bpf_pcap_file_hdr(int dlt, int snaplen)
{
	const struct pcap_file_header pfh = {
		.magic = 0xa1b2c3d4,
		.version_major = PCAP_VERSION_MAJOR,
		.version_minor = PCAP_VERSION_MINOR,
		.thiszone = 0, /* we work in UTC */
		.sigfigs = 0,
		.snaplen = snaplen,
		.linktype = dlt,
	};
	ssize_t rv;

	rv = write(1, &pfh, sizeof(pfh));
	if (rv == -1)
		err(1, "pcap header write");
	if ((size_t)rv < sizeof(pfh))
		errx(1, "pcap header short write");
}

#define PCAP_PKTS 64

static void
bpf_pcap(const uint8_t *buf, size_t len, int snaplen)
{
	ssize_t rv;

	struct pcap_pkthdr pps[PCAP_PKTS], *pp;
	struct iovec iovs[PCAP_PKTS * 2], *iov = iovs;
	size_t np = 0;

	for (;;) {
		const struct bpf_hdr *bh;
		size_t bpflen, caplen;

		/* the kernel lied to us.  */
		if (len < sizeof(*bh))
			errx(1, "short bpf header");

		bh = (const struct bpf_hdr *)buf;
		bpflen = bh->bh_hdrlen + bh->bh_caplen;

		/*
		 * If the bpf header plus data doesn't fit in what's
		 * left of the buffer, we've got a problem...
		 */
		if (bpflen > len)
			errx(1, "short bpf read");

		if (np >= PCAP_PKTS) {
			rv = writev(1, iovs, iov - iovs);
			if (rv == -1)
				err(1, "pcap write");
			iov = iovs;
			np = 0;
		}

		caplen = bh->bh_caplen;
		if (caplen > (size_t)snaplen)
			caplen = snaplen;

		pp = &pps[np++];

		pp->ts = bh->bh_tstamp;
		pp->caplen = caplen;
		pp->len = bh->bh_datalen;

		iov->iov_base = pp;
		iov->iov_len = sizeof(*pp);
		iov++;
		iov->iov_base = (void *)(buf + bh->bh_hdrlen);
		iov->iov_len = caplen;
		iov++;

		bpflen = BPF_WORDALIGN(bpflen);
		if (len <= bpflen) {
			/* everything is consumed */
			break;
		}

		/* Move the lop to the next packet */
		buf += bpflen;
		len -= bpflen;
	}

	if (np > 0) {
		rv = writev(1, iovs, iov - iovs);
		if (rv == -1)
			err(1, "pcap write");
	}

}

static void
bpf_dispatch(int bpfd, const char *ifname, int dlt, int snaplen, int buflen)
{
	size_t blen = buflen;
	uint8_t *buf;

	buf = malloc(blen);
	if (buf == NULL)
		err(1, "bpf buffer %zu", blen);

	bpf_pcap_file_hdr(dlt, snaplen);

	for (;;) {
		ssize_t rv;

		rv = read(bpfd, buf, blen);
		if (rv == -1) {
			err(1, "%s read", ifname);
		}

		if (rv == 0) {
			/* bpf buffer is empty */
			continue;
		}

		bpf_pcap(buf, rv, snaplen);
	}
}

static int
bpf_open(void)
{
	struct bpf_version bv;
	int bpfd;

	bpfd = open(_DEV_BPF, O_RDONLY);
	if (bpfd == -1)
		err(1, "%s", _DEV_BPF);

	if (ioctl(bpfd, BIOCVERSION, &bv) == -1)
		err(1, "%s BIOCVERSION", _DEV_BPF);

	if (bv.bv_major != BPF_MAJOR_VERSION) {
		errx(1, "%s: major %u, expected %u", _DEV_BPF,
		    bv.bv_major, BPF_MAJOR_VERSION);
	}
	if (bv.bv_minor < BPF_MINOR_VERSION) {
		errx(1, "%s: minor %u, expected >= %u", _DEV_BPF,
		    bv.bv_minor, BPF_MINOR_VERSION);
	}

	return (bpfd);
}

static int
bpf_getbuflen(int bpfd)
{
	unsigned int blen;

	if (ioctl(bpfd, BIOCGBLEN, &blen) == -1)
		return (-1);

	return (blen);
}

static int
bpf_setbuflen(int bpfd, int buflen)
{
	unsigned int blen = buflen;

	if (ioctl(bpfd, BIOCGBLEN, &blen) == -1)
		return (-1);

	return (blen);
}

static void
bpf_setif(int bpfd, const char *ifname)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	if (strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name)) >=
	    sizeof(ifr.ifr_name))
		errx(1, "interface name is too long");

	if (ioctl(bpfd, BIOCSETIF, &ifr) == -1)
		err(1, "%s: set bpf interface", ifname);
}

static int
bpf_setf(int bpfd, struct bpf_program *bf)
{
	return (ioctl(bpfd, BIOCSETF, bf));
}

static int
bpf_dirfilt(int bpfd, unsigned int dir)
{
	return (ioctl(bpfd, BIOCSDIRFILT, &dir));
}

static int
bpf_promisc(int bpfd)
{
	return (ioctl(bpfd, BIOCPROMISC, NULL));
}

static int
bpf_setdlt(int bpfd, int dlt)
{
	unsigned int r = dlt;
	return (ioctl(bpfd, BIOCSDLT, &r));
}

static int
bpf_getdlt(int bpfd)
{
	unsigned int r;

	if (ioctl(bpfd, BIOCGDLT, &r) == -1)
		return (-1);

	if (r > INT_MAX) {
		errno = ERANGE;
		return (-1);
	}

	return (r);
}

static int
bpf_wtimeout(int bpfd, int waitms)
{
	struct timeval tv = {
		.tv_sec = waitms / 1000,
		.tv_usec = (waitms % 1000) * 1000,
	};

	return (ioctl(bpfd, BIOCSWTIMEOUT, &tv));
}

static int
bpf_wfilter(int bpfd)
{
	struct bpf_insn insns[] = { { BPF_RET, 0, 0, -1 } };
	struct bpf_program bf = {
		.bf_len = nitems(insns),
		.bf_insns = insns,
	};

	return (ioctl(bpfd, BIOCSETWF, &bf));
}

static int
bpf_lock(int bpfd)
{
	return (ioctl(bpfd, BIOCLOCK, NULL));
}

static int
args2string(struct string *str, int argc, char **argv)
{
	size_t slens[32];
	size_t *lens = slens;
	char *buf, *ptr;
	size_t len = argc; /* count spaces between args and trailing nul */
	int i;
	int rv = -1;

	if ((size_t)argc > nitems(slens)) {
		lens = calloc(argc, sizeof(*lens));
		if (lens == NULL)
			return (rv);
	}

	for (i = 0; i < argc; i++)
		len += lens[i] = strlen(argv[i]);

	buf = malloc(len);
	if (buf == NULL)
		goto err;

	ptr = buf;
	for (i = 0; i < argc; i++) {
		memcpy(ptr, argv[i], lens[i]);
		ptr += lens[i];
		*(ptr++) = ' ';
	}

	/* nul terminate */
	len--;
	buf[len] = '\0';

	str->buf = buf;
	str->len = len;

	rv = 0;
err:
	if (lens != slens)
		free(lens);

	return (rv);
}

static void
filter_compile(struct bpf_program *bf, int dlt, int snaplen, const char *expr)
{
	pcap_t *ph;

	ph = pcap_open_dead(dlt, snaplen);
	if (ph == NULL)
		err(1, "pcap_open_dead");

	if (pcap_compile(ph, bf, expr, 1, PCAP_NETMASK_UNKNOWN) == -1)
		errx(1, "%s", pcap_geterr(ph));

	pcap_close(ph);
}

static int
gidset_match(const gid_t *gidset, int gidsetlen, gid_t gid)
{
	int i;

	for (i = 0; i < gidsetlen; i++) {
		if (gidset[i] == gid)
			return (1);
	}

	return (0);
}

static struct spanner_iface *
iface_match(struct spanner_config *c,
    uid_t uid, gid_t gid, const gid_t *gidset, int gidsetlen,
    const char *ifname)
{
	struct spanner_iface *iface;
	gid_t igid;

	TAILQ_FOREACH(iface, &c->c_ifaces, i_entry) {
		switch (iface->i_priv.p_type) {
		case PRIV_UID:
			if (iface->i_priv.p_id.uid != uid)
				continue;
			break;
		case PRIV_GID:
			igid = iface->i_priv.p_id.gid;
			if (gid != igid &&
			    !gidset_match(gidset, gidsetlen, igid))
				continue;
			break;
		default:
			abort();
		}

		if (strcmp(iface->i_ifname, ifname) == 0)
			return (iface);
	}

	return (NULL);
}
