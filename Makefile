PROG=		spanner
SRCS=		spanner.c parse.y
MAN=

CFLAGS+=	-I${.CURDIR}

LDADD=		-lpcap
DPADD=		${LIBPCAP}

BINDIR=		/opt/local/bin
BINOWN=		root
BINGRP=		spanner
BINMODE=	4550

WARNINGS=	Yes
DEBUG=		-g

.include <bsd.prog.mk>
