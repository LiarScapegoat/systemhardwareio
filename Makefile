# system_hardware_io KPM Module
#
# Usage:
#   make                  - release build
#   make DEBUG=1          - debug build with verbose logging
#   make clean            - clean build artifacts
#
# Set KDIR to your kernel headers path before building:
#   KDIR=/path/to/kernel make

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

ifdef DEBUG
EXTRA_CFLAGS += -DDEBUG
endif

EXTRA_CFLAGS += -I$(PWD)/src

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f *.o *.mod *.mod.c *.symvers *.order
