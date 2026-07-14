#!/usr/bin/env python3
"""Decode a HID report descriptor and report how Linux will interpret it.

    ./hid-rdesc.py /sys/bus/hid/devices/0003:36E6:8001.0019/report_descriptor
    ./hid-rdesc.py --hex 0501090401a1...

The interesting part is the trailing analysis: it works out, for each input
report, which evdev codes hid-input will pick, and therefore whether joydev
will create a /dev/input/js* node. That is the question this whole repo exists
to answer.
"""

import sys

ITEM = {
    (0x04, 0): "Usage Page", (0x08, 0): "Usage", (0x14, 0): "Logical Minimum",
    (0x24, 0): "Logical Maximum", (0x34, 0): "Physical Minimum",
    (0x44, 0): "Physical Maximum", (0x54, 0): "Unit Exponent", (0x64, 0): "Unit",
    (0x74, 0): "Report Size", (0x84, 0): "Report ID", (0x94, 0): "Report Count",
    (0x18, 0): "Usage Minimum", (0x28, 0): "Usage Maximum",
    (0xa0, 0): "Collection", (0xc0, 0): "End Collection",
    (0x80, 0): "Input", (0x90, 0): "Output", (0xb0, 0): "Feature",
}
PAGE = {0x01: "Generic Desktop", 0x07: "Keyboard", 0x09: "Button",
        0x0c: "Consumer", 0xff00: "Vendor Defined"}
GD = {0x01: "Pointer", 0x02: "Mouse", 0x04: "Joystick", 0x05: "Gamepad",
      0x06: "Keyboard", 0x30: "X", 0x31: "Y", 0x32: "Z", 0x33: "Rx",
      0x34: "Ry", 0x35: "Rz", 0x36: "Slider", 0x37: "Dial", 0x38: "Wheel",
      0x39: "Hat switch"}
COLL = {0x00: "Physical", 0x01: "Application", 0x02: "Logical"}


def items(buf):
    i = 0
    while i < len(buf):
        b = buf[i]
        size = b & 0x03
        size = 4 if size == 3 else size
        tag = b & 0xfc
        val = int.from_bytes(buf[i + 1:i + 1 + size], "little") if size else 0
        yield i, tag, val, buf[i:i + 1 + size]
        i += 1 + size


def flags(v):
    f = ["Const" if v & 1 else "Data", "Var" if v & 2 else "Ary",
         "Rel" if v & 4 else "Abs"]
    if v & 0x40:
        f.append("Null")
    return ",".join(f)


def decode(buf):
    depth = 0
    state = {"page": 0, "app": None, "rid": None, "rsize": 0, "rcount": 0,
             "umin": None, "umax": None, "usages": []}
    fields = []          # (report_id, application, page, usages, count, size, flags)
    coll_stack = []

    for off, tag, val, raw in items(buf):
        name = ITEM.get((tag, 0), f"tag 0x{tag:02x}")
        pretty = ""

        if tag == 0xc0:
            depth -= 1
            if coll_stack:
                coll_stack.pop()
        indent = "  " * max(depth, 0)

        if tag == 0x04:
            state["page"] = val
            pretty = f"({PAGE.get(val, hex(val))})"
        elif tag == 0x08:
            state["usages"].append(val)
            if state["page"] == 0x01:
                pretty = f"({GD.get(val, hex(val))})"
            else:
                pretty = f"(0x{val:02x})"
        elif tag == 0x18:
            state["umin"] = val
            pretty = f"({val})"
        elif tag == 0x28:
            state["umax"] = val
            pretty = f"({val})"
        elif tag == 0xa0:
            usage = state["usages"][-1] if state["usages"] else None
            app = None
            if val == 0x01:  # Application collection
                app = (state["page"], usage) if usage is not None else (None, None)
            coll_stack.append(app)
            pretty = f"({COLL.get(val, val)})"
            if val == 0x01 and usage is None:
                pretty += "   <-- NO USAGE: application is undefined!"
            state["usages"] = []
        elif tag == 0x84:
            state["rid"] = val
            pretty = f"({val})"
        elif tag == 0x74:
            state["rsize"] = val
            pretty = f"({val})"
        elif tag == 0x94:
            state["rcount"] = val
            pretty = f"({val})"
        elif tag in (0x14, 0x24, 0x34, 0x44, 0x64):
            pretty = f"({val})"
        elif tag in (0x80, 0x90, 0xb0):
            pretty = f"({flags(val)})"
            # innermost enclosing *application* collection wins
            app = next((a for a in reversed(coll_stack) if a is not None), None)
            n_usages = len(state["usages"])
            if state["umin"] is not None and state["umax"] is not None:
                n_usages = state["umax"] - state["umin"] + 1
            if tag == 0x80:
                fields.append({
                    "rid": state["rid"], "app": app, "page": state["page"],
                    "n_usages": n_usages, "count": state["rcount"],
                    "size": state["rsize"], "flags": val,
                    "umin": state["umin"], "umax": state["umax"],
                })
            state["usages"] = []
            state["umin"] = state["umax"] = None

        hexs = " ".join(f"{b:02x}" for b in raw)
        print(f"{off:4d}  {hexs:<12s} {indent}{name} {pretty}")

        if tag == 0xa0:
            depth += 1

    return fields


HID_GD_JOYSTICK = (0x01, 0x04)
HID_GD_GAMEPAD = (0x01, 0x05)


def analyse(fields):
    print()
    print("=" * 70)
    print("How Linux will map this")
    print("=" * 70)

    has_btn_joystick = False
    has_abs_axis = False
    problems = []

    for f in fields:
        # Constant fields are padding; hid-input ignores them, so do we.
        if f["flags"] & 0x01:
            continue

        if f["page"] == 0x09:  # Button page
            app = f["app"]
            n = f["n_usages"]
            if app == HID_GD_JOYSTICK:
                lo = "BTN_JOYSTICK (0x120)"
                has_btn_joystick = True
                codes = f"BTN_JOYSTICK+0..15, then BTN_TRIGGER_HAPPY+16.."
            elif app == HID_GD_GAMEPAD:
                lo = "BTN_GAMEPAD (0x130)"
                has_btn_joystick = True
                codes = "BTN_GAMEPAD.."
            else:
                lo = "BTN_MISC (0x100)"
                codes = "BTN_MISC+0.. -- NOT joystick buttons"
                problems.append(
                    "buttons land on BTN_MISC because field->application is "
                    f"{app!r}, not Joystick -- joydev will not bind")
            print(f"\n  report {f['rid']}: {n} buttons -> {lo}")
            print(f"    {codes}")
            if f["count"] != n:
                problems.append(
                    f"Report Count ({f['count']}) != usage count ({n}): the "
                    f"{f['count'] - n} extra bits alias onto the last usage "
                    "(phantom stuck button)")

        elif f["page"] == 0x01:
            for u in range(f["n_usages"] or 1):
                pass
            if f["count"] and f["size"]:
                rel = bool(f["flags"] & 0x04)
                const = bool(f["flags"] & 0x01)
                if const:
                    continue
                print(f"\n  report {f['rid']}: Generic Desktop field, "
                      f"{f['count']}x{f['size']} bits, "
                      f"{'Rel' if rel else 'Abs'}")
                if rel and f["count"] * f["size"] > 32:
                    problems.append(
                        f"report {f['rid']}: {f['count']} relative bytes on the "
                        "Generic Desktop page hit hid-input's `unknown:` fallback "
                        "and all map to REL_MISC -- continuous event spam")

        elif f["page"] == 0xff00:
            print(f"\n  report {f['rid']}: vendor page -> ignored by hid-input "
                  "(hidraw only). Good.")

    # hat
    print()
    print("-" * 70)
    if has_btn_joystick or has_abs_axis:
        print("joydev: WILL bind -> /dev/input/js* is created -> games see it")
    else:
        print("joydev: will NOT bind (needs ABS_X, ABS_WHEEL, ABS_THROTTLE or")
        print("        BTN_JOYSTICK; a hat alone is not enough)")
        print("        => no /dev/input/js* => ACC cannot see this device")

    if problems:
        print()
        print("Problems:")
        for p in problems:
            print(f"  * {p}")
    else:
        print("\nNo problems found.")


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--hex":
        buf = bytes.fromhex(sys.argv[2].replace(" ", ""))
    elif len(sys.argv) > 1:
        buf = open(sys.argv[1], "rb").read()
    else:
        print(__doc__)
        return 1
    print(f"{len(buf)} bytes\n")
    analyse(decode(buf))
    return 0


if __name__ == "__main__":
    sys.exit(main())
