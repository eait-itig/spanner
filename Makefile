PROG=		spanner
SRCS=		spanner.c parse.y
MAN=

CFLAGS+=	-I${.CURDIR}

LDADD=		-lpcap
DPADD=		${LIBPCAP}

BINDIR=		/opt/local/bin
BINMODE=	4555

WARNINGS=	Yes
DEBUG=		-g

.include <bsd.prog.mk>
