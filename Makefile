CC? = cc
CFLAGS = -O2 -pipe -std=c11 -Wall -Wextra -Wpedantic
LDFLAGS =
LDLIBS = -lssl -lcrypto

TARGETS = apop_test smtp_test

.PHONY: all clean

all: ${TARGETS}

apop_test: apop_test.c
	${CC} ${CFLAGS} -o ${.TARGET} ${.ALLSRC} ${LDFLAGS} ${LDLIBS}

smtp_test: smtp_test.c
	${CC} ${CFLAGS} -o ${.TARGET} ${.ALLSRC} ${LDFLAGS} ${LDLIBS}

clean:
	rm -f ${TARGETS} *.o
