CC = gcc
CFLAGS_RT = -std=gnu11 -O3 -march=native -mtune=native -DNDEBUG -Wall -Wextra -pthread
CFLAGS_DBG = -std=gnu11 -O0 -g -Wall -Wextra

all: rt_mill_net fuzz_parser rt_crash_demo

rt_mill_net: src/rt_mill_net.c src/protocol.h
	$(CC) $(CFLAGS_RT) src/rt_mill_net.c -o rt_mill_net

fuzz_parser: fuzz/fuzz_parser.c src/protocol.h
	$(CC) -std=gnu11 -O2 -g -Wall -Wextra fuzz/fuzz_parser.c -o fuzz_parser

rt_crash_demo: crash_test/trigger_crash.c src/protocol.h
	$(CC) $(CFLAGS_DBG) crash_test/trigger_crash.c -o rt_crash_demo

clean:
	rm -f rt_mill_net fuzz_parser fuzz_parser_afl rt_crash_demo core core.* results_host*.csv

.PHONY: all clean
