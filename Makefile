# PXN CB1 button box -- HID-BPF report descriptor fixup
#
#   make deps      check the toolchain is present
#   make           build build/0010-PXN__CB1.bpf.o
#   make test      attach to the live device (does not survive replug)
#   make detach    undo `make test`
#   make install   install + udev rule (survives replug and reboot)
#   make uninstall remove it
#   make show      print the device's current descriptor and evdev capabilities

BPF_SRC     := src/PXN__CB1.bpf.c
BPF_OBJ     := build/0010-PXN__CB1.bpf.o
INCLUDE     := include
VMLINUX_H   := $(INCLUDE)/vmlinux.h

# Headers that the kernel's own HID-BPF programs are built against.
KERNEL_RAW  := https://raw.githubusercontent.com/torvalds/linux/master/drivers/hid/bpf/progs
HDRS        := hid_bpf.h hid_bpf_async.h hid_bpf_helpers.h \
               hid_report_descriptor_helpers.h hid_report_helpers.h hid_usages.h
HDR_FILES   := $(addprefix $(INCLUDE)/,$(HDRS))

VID_PID     := 36E6:8001
SYSFS_GLOB  := /sys/bus/hid/devices/0003:36E6:8001.*

CLANG       ?= clang
BPFTOOL     ?= bpftool
LLVM_STRIP  ?= llvm-strip
ARCH        := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

# asm/*.h lives in the multiarch include dir; clang -target bpf won't find it
# on its own, so point at it explicitly.
ASM_INCLUDE := $(shell dirname $$(find /usr/include -name errno.h -path '*asm*' 2>/dev/null | head -1) 2>/dev/null)/..

CFLAGS := -O2 -g -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I$(INCLUDE) -I$(ASM_INCLUDE)

.PHONY: all deps test detach install uninstall show clean distclean

all: $(BPF_OBJ)

# ---------------------------------------------------------------- toolchain --

deps:
	@missing=""; \
	for t in $(CLANG) $(LLVM_STRIP) $(BPFTOOL); do \
		command -v $$t >/dev/null 2>&1 || missing="$$missing $$t"; \
	done; \
	[ -e /usr/include/bpf/bpf_tracing.h ] || missing="$$missing libbpf-dev"; \
	if [ -n "$$missing" ]; then \
		echo "missing:$$missing"; \
		echo; \
		echo "  sudo apt install build-essential clang llvm libbpf-dev \\"; \
		echo "                   linux-tools-common linux-tools-generic"; \
		echo; \
		exit 1; \
	fi
	@echo "toolchain ok"
	@command -v udev-hid-bpf >/dev/null 2>&1 || { \
		echo; \
		echo "note: udev-hid-bpf is not installed -- needed for 'make test' and"; \
		echo "      'make install', but not to build. It is not packaged; build it:"; \
		echo; \
		echo "  sudo apt install cargo meson ninja-build"; \
		echo "  git clone https://gitlab.freedesktop.org/libevdev/udev-hid-bpf.git"; \
		echo "  cd udev-hid-bpf && meson setup builddir --prefix=/usr \\"; \
		echo "    && meson compile -C builddir && sudo meson install -C builddir"; \
	}
	@grep -q 'CONFIG_HID_BPF=y' /boot/config-$$(uname -r) 2>/dev/null \
		&& echo "kernel: CONFIG_HID_BPF=y" \
		|| echo "WARNING: CONFIG_HID_BPF not enabled in this kernel"
	@test -f /sys/kernel/btf/vmlinux \
		&& echo "kernel: BTF present" \
		|| echo "WARNING: /sys/kernel/btf/vmlinux missing (need CONFIG_DEBUG_INFO_BTF)"

# ------------------------------------------------------------------- headers --

$(VMLINUX_H):
	@mkdir -p $(INCLUDE)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(INCLUDE)/%.h:
	@mkdir -p $(INCLUDE)
	curl -sSfL $(KERNEL_RAW)/$*.h -o $@

# --------------------------------------------------------------------- build --

$(BPF_OBJ): $(BPF_SRC) $(VMLINUX_H) $(HDR_FILES)
	@mkdir -p build
	$(CLANG) $(CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@
	@echo "built $@"

# ---------------------------------------------------------------- attach/run --

# Attach to the live device now. Lost on unplug/reboot -- use `make install`
# for the persistent version. Only the joystick interface will accept it; the
# keyboard interface is rejected by probe(), which is expected and harmless.
test: $(BPF_OBJ)
	@found=0; \
	for d in $(SYSFS_GLOB); do \
		[ -e "$$d" ] || continue; \
		echo "--> $$d"; \
		sudo udev-hid-bpf add "$$d" ./$(BPF_OBJ) && found=1; \
	done; \
	[ $$found = 1 ] || { echo "no PXN CB1 ($(VID_PID)) found on the bus"; exit 1; }
	@echo
	@$(MAKE) --no-print-directory verify

detach:
	@for d in $(SYSFS_GLOB); do \
		[ -e "$$d" ] || continue; \
		sudo udev-hid-bpf remove "$$d" || true; \
	done

install: $(BPF_OBJ)
	sudo udev-hid-bpf install ./$(BPF_OBJ)
	@echo "installed -- replug the CB1 (or reboot) and it will attach automatically"

uninstall:
	sudo udev-hid-bpf uninstall ./$(BPF_OBJ) || true

# --------------------------------------------------------------------- checks --

# The whole point: a js node must exist for the CB1.
verify:
	@echo "=== joystick nodes ==="
	@for j in /dev/input/js*; do \
		[ -e "$$j" ] || continue; \
		printf '  %s  %s\n' "$$j" \
			"$$(udevadm info --query=property --name=$$j 2>/dev/null \
			    | sed -n 's/^ID_MODEL=//p')"; \
	done
	@echo
	@if ls -l /dev/input/by-id/ 2>/dev/null | grep -qi 'PXN.*joystick'; then \
		echo "PASS: the CB1 now has a joystick node"; \
		ls -l /dev/input/by-id/ | grep -i pxn; \
	else \
		echo "FAIL: still no js node for the CB1"; \
	fi

show:
	@for d in $(SYSFS_GLOB); do \
		[ -e "$$d" ] || continue; \
		echo "=== $$d"; \
		printf '  rdesc (%s bytes): ' \
			"$$(( $$(xxd -p "$$d/report_descriptor" | tr -d '\n' | wc -c) / 2 ))"; \
		xxd -p "$$d/report_descriptor" | tr -d '\n'; echo; \
	done
	@echo
	@echo "=== evdev capabilities ==="
	@awk '/^I:/{b=""} {b=b $$0 ORS} /^$$/{if (b ~ /PXN/) print b}' /proc/bus/input/devices

decode: tools/hid-rdesc.py
	@for d in $(SYSFS_GLOB); do \
		[ -e "$$d" ] || continue; \
		echo "=== $$d"; \
		python3 tools/hid-rdesc.py "$$d/report_descriptor"; \
	done

clean:
	rm -rf build

distclean: clean
	rm -rf $(INCLUDE)
