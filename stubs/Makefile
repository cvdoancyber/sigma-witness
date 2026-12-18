CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra

all: wexec

wexec: wexec.c
	$(CC) $(CFLAGS) -static -o $@ $<

clean:
	rm -f wexec

.PHONY: all clean
