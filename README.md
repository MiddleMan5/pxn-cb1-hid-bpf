# pxn-cb1-hid-bpf

HID-BPF fixup for the PXN CB1 button box (USB `36e6:8001`).

The CB1 enumerates on Linux without any missing drivers, but its HID report descriptor is broken enough that the joystick interface never gets treated as a real game controller. This patch fixes the descriptor at runtime so the device works as expected.

## What it fixes

The joystick interface has three descriptor bugs:

1. It declares `Usage (Joystick)`, then wraps the buttons and hat switch in a second unnamed `Collection(Application)`. As a result, `hid-input` maps the buttons as `BTN_MISC` instead of `BTN_JOYSTICK`, `joydev` never binds, and no `/dev/input/js*` device is created.
2. It declares `Report Count (32)` but only defines 26 button usages. The remaining bits alias onto button 26, leaving it permanently pressed.
3. The RGB/config report (`0x24`) is incorrectly declared as relative Generic Desktop data, so `hid-input` generates a constant stream of `REL_MISC` events while the device is idle.

Fixing those issues produces a normal joystick device that works with native Linux software.

Assetto Corsa Competizione under Proton has one additional problem: SDL3 won't recognize a joystick unless it exposes `ABS_X` and `ABS_Y`. Since the CB1 has no analog inputs, this program injects two dummy axes and keeps them centered so SDL accepts the device.

## Compatibility

* PXN CB1 (`36e6:8001`). Other PXN devices are untested.
* Linux 6.3+ with `CONFIG_HID_BPF=y` and BTF (`CONFIG_DEBUG_INFO_BTF=y`).
* Tested on Ubuntu 6.17 with a MOZA R12 and ACC under Proton Experimental.

Verify your kernel:

```sh
grep -E 'CONFIG_HID_BPF|CONFIG_DEBUG_INFO_BTF=' /boot/config-$(uname -r)
test -f /sys/kernel/btf/vmlinux && echo "btf ok"
```

## Dependencies

Build requirements:

* `clang`, `llvm` (`llvm-strip`), `make`
* `libbpf-dev`
* `bpftool`
* `curl`
* `python3`

```sh
sudo apt install build-essential clang llvm libbpf-dev curl python3 \
                 linux-tools-common linux-tools-generic
```

To load HID-BPF programs you'll also need `udev-hid-bpf`, which isn't packaged for Debian or Ubuntu. It requires a recent Rust toolchain, so `rustup` is the easiest installation method.

```sh
sudo apt remove cargo rustc

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

sudo apt install meson ninja-build

git clone https://gitlab.freedesktop.org/libevdev/udev-hid-bpf.git
cd udev-hid-bpf

meson setup builddir --prefix=/usr
meson compile -C builddir
sudo meson install -C builddir
```

## Build and install

```sh
make
sudo make install
make verify
```

After installing, unplug and reconnect the CB1.

Useful targets:

| Target           | Description                                                    |
| ---------------- | -------------------------------------------------------------- |
| `make test`      | Attach to the live device without installing.                  |
| `make verify`    | Check that a `/dev/input/js*` device was created.              |
| `make show`      | Dump the raw report descriptor and evdev capabilities.         |
| `make decode`    | Decode the report descriptor and show how Linux interprets it. |
| `make detach`    | Detach the test program.                                       |
| `make uninstall` | Remove the installed program and udev rule.                    |

`make test` probes both HID interfaces; the keyboard interface is expected to be rejected.

## Acknowledgements

This project was heavily inspired by the HID-BPF examples in the kernel tree, especially `FR-TEC__Raptor-Mach-2.bpf.c` and `Thrustmaster__TCA-Yoke-Boeing.bpf.c`.

Useful references:

* `udev-hid-bpf` and its tutorial
* HID-BPF kernel documentation
* Existing Windows workarounds using HIDHide and AntiMicroX, which solve the same usability problem by hiding and re-injecting input rather than correcting the descriptor itself.
