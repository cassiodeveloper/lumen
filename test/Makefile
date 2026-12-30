CORE := ../firmware/components/lumen_core
MAIN := ../firmware/main
SAN  := -fsanitize=address,undefined
CFLAGS := -std=gnu99 -O1 -g -Wall -Wextra -Werror $(SAN) -I$(CORE)/include
PY ?= python3

all: test_core test_blocklist list_check dns_e2e

test_core: test_core.c $(CORE)/lumen_core.c $(CORE)/include/lumen_core.h
	$(CC) $(CFLAGS) -o $@ test_core.c $(CORE)/lumen_core.c

# firmware blocklist.c over a fake flash and a fake internet
test_blocklist: test_blocklist.c $(MAIN)/blocklist.c $(CORE)/lumen_core.c
	$(CC) $(CFLAGS) -Wno-unused-parameter -Wno-unused-function -Wno-format -Ishim -I$(MAIN) -o $@ test_blocklist.c $(CORE)/lumen_core.c -lpthread

list_check: list_check.c $(CORE)/lumen_core.c
	$(CC) -O2 -Wall -I$(CORE)/include -o $@ list_check.c $(CORE)/lumen_core.c

# firmware dns_server.c compiled for Linux through the shims in shim/
dns_e2e: dns_e2e.c $(MAIN)/dns_server.c $(CORE)/lumen_core.c
	$(CC) $(CFLAGS) -DLUMEN_DNS_PORT=5353 -Ishim -I$(MAIN) \
	  -o $@ dns_e2e.c $(MAIN)/dns_server.c $(CORE)/lumen_core.c -lpthread

run: test_core test_blocklist
	./test_core
	./test_blocklist

# needs: pip install dnspython ; uses 127.0.0.2/127.0.0.3 as fake upstreams
e2e: dns_e2e
	$(PY) fake_upstream.py & UP=$$!; ./dns_e2e 2>/dev/null & SRV=$$!; sleep 1; \
	$(PY) e2e_client.py; RC=$$?; kill $$SRV $$UP; exit $$RC

clean:
	rm -f test_core test_blocklist list_check dns_e2e
.PHONY: all run e2e clean
