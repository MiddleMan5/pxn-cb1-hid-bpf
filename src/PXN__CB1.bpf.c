// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 */

#include "vmlinux.h"
#include "hid_bpf.h"
#include "hid_bpf_helpers.h"
#include <bpf/bpf_tracing.h>

#define VID_PXN		0x36E6
#define PID_CB1		0x8001

/* The joystick interface (if01) ships a 124-byte descriptor. The keyboard
 * interface (if00) on the same VID/PID ships 50 bytes; we must not touch it.
 */
#define CB1_JOYSTICK_RDESC_SIZE	124

HID_BPF_CONFIG(
	HID_DEVICE(BUS_USB, HID_GROUP_GENERIC, VID_PXN, PID_CB1),
);

/*
 * The PXN CB1 button box works on Windows but is unusable on Linux: no
 * /dev/input/js* node is ever created, so games (ACC, AC, Le Mans Ultimate,
 * anything using SDL or Wine/Proton's dinput) never list it as a controller.
 *
 * Three things are wrong with the stock descriptor.
 *
 * 1. Bogus nested Application collections.
 *
 *    The buttons and the hat each sit inside their own *unnamed* nested
 *    Collection(Application) inside the outer Usage(Joystick) collection:
 *
 *        05 01        Usage Page (Generic Desktop)
 *        09 04        Usage (Joystick)
 *        a1 01        Collection (Application)
 *        85 01          Report ID (1)
 *        a1 01          Collection (Application)   <-- no Usage, and nested
 *        05 09            Usage Page (Button)
 *        ...
 *
 *    hid-input decides which evdev codes a button maps to by looking at
 *    field->application (see hidinput_configure_usage(), HID_UP_BUTTON case).
 *    Because the fields belong to the *inner*, usage-less application
 *    collection rather than to Usage(Joystick), field->application is not
 *    HID_GD_JOYSTICK, so the switch falls through to the default arm and the
 *    buttons are mapped to BTN_MISC + n (0x100..0x119) instead of
 *    BTN_JOYSTICK / BTN_TRIGGER_HAPPY.
 *
 *    joydev only binds to a device that reports one of ABS_X, ABS_WHEEL,
 *    ABS_THROTTLE or BTN_JOYSTICK (see joydev_ids[]). The CB1 has a hat but
 *    no ABS_X, and after the mismapping above it has no BTN_JOYSTICK either --
 *    so no js node, so no game sees it. This is the root cause.
 *
 *    Fix: drop the nested collections and put the fields directly under
 *    Usage(Joystick) / Collection(Application).
 *
 * 2. Report Count (32) with only 26 button usages.
 *
 *    The report declares 32 one-bit fields but supplies Usage Min 1 / Usage
 *    Max 26. HID says the trailing controls inherit the last usage, so the 6
 *    padding bits all alias onto button 26. The device leaves junk in them,
 *    which is the "button 27 is permanently pressed" that CB1 owners report.
 *
 *    Fix: 26 button bits + 6 bits of explicit constant padding. The report
 *    stays 40 bits (5 bytes) wide, so the hat keeps its byte offset.
 *
 * 3. A 63-byte vendor/config channel declared on the Generic Desktop page.
 *
 *    Report ID 0x24 is the RGB/programming channel used by PXN's Windows
 *    config tool, but it is declared as Usage Page (Generic Desktop),
 *    Usage(0x01) with Input(Data,Var,Rel). hid-input cannot map that, hits its
 *    `unknown:` fallback, sees HID_MAIN_ITEM_RELATIVE and maps all 63 bytes to
 *    REL_MISC. The device streams this report continuously, so the CB1 emits
 *    ~60 REL_MISC events/sec forever, whether or not you touch it. That is the
 *    "flickering between gamepad and keyboard icons" people see.
 *
 *    Fix: move it to a vendor-defined usage page (0xFF00). hid-input ignores
 *    HID_UP_MSVENDOR outright, so the spam stops -- and because hidraw is
 *    unaffected, PXN's config tool still works if you run it under Wine.
 *
 * The Consumer Control collection (report ID 0x48, media keys) is left alone.
 * The keyboard interface (if00) is left alone: it is a separate USB interface
 * with its own descriptor, and the probe below refuses to attach to it.
 *
 * After the fix, buttons 1-16 map to BTN_JOYSTICK..BTN_JOYSTICK+15 and buttons
 * 17-26 to BTN_TRIGGER_HAPPY17.., the hat stays on ABS_HAT0X/ABS_HAT0Y, joydev
 * binds, and a /dev/input/js* node appears.
 */
static const __u8 fixed_rdesc[] = {
	0x05, 0x01,		/* Usage Page (Generic Desktop)		*/
	0x09, 0x04,		/* Usage (Joystick)			*/
	0xa1, 0x01,		/* Collection (Application)		*/
	0x85, 0x01,		/*   Report ID (1)			*/
	0x05, 0x09,		/*   Usage Page (Button)		*/
	0x19, 0x01,		/*   Usage Minimum (Button 1)		*/
	0x29, 0x1a,		/*   Usage Maximum (Button 26)		*/
	0x15, 0x00,		/*   Logical Minimum (0)		*/
	0x25, 0x01,		/*   Logical Maximum (1)		*/
	0x75, 0x01,		/*   Report Size (1)			*/
	0x95, 0x1a,		/*   Report Count (26)			*/
	0x81, 0x02,		/*   Input (Data,Var,Abs)		*/
	0x75, 0x01,		/*   Report Size (1)			*/
	0x95, 0x06,		/*   Report Count (6)			*/
	0x81, 0x03,		/*   Input (Cnst,Var,Abs) -- padding	*/
	0x05, 0x01,		/*   Usage Page (Generic Desktop)	*/
	0x09, 0x39,		/*   Usage (Hat switch)			*/
	0x15, 0x01,		/*   Logical Minimum (1)		*/
	0x25, 0x08,		/*   Logical Maximum (8)		*/
	0x35, 0x00,		/*   Physical Minimum (0)		*/
	0x46, 0x3b, 0x01,	/*   Physical Maximum (315)		*/
	0x66, 0x14, 0x00,	/*   Unit (EngRotation: Degrees)	*/
	0x75, 0x08,		/*   Report Size (8)			*/
	0x95, 0x01,		/*   Report Count (1)			*/
	0x81, 0x02,		/*   Input (Data,Var,Abs)		*/

	/* Dummy X/Y axes. The CB1 has no analog inputs, but a joystick with
	 * no ABS_X/ABS_Y is unusual enough that some enumerators refuse to
	 * treat it as a game controller. These two bytes are not sent by the
	 * device -- the report is grown and centred in pxn_cb1_fix_event()
	 * below, so they read as a permanently centred stick.
	 */
	0x09, 0x30,		/*   Usage (X)				*/
	0x09, 0x31,		/*   Usage (Y)				*/
	0x15, 0x00,		/*   Logical Minimum (0)		*/
	0x26, 0xff, 0x00,	/*   Logical Maximum (255)		*/
	0x75, 0x08,		/*   Report Size (8)			*/
	0x95, 0x02,		/*   Report Count (2)			*/
	0x81, 0x02,		/*   Input (Data,Var,Abs)		*/
	0xc0,			/* End Collection			*/

	0x06, 0x00, 0xff,	/* Usage Page (Vendor Defined 0xFF00)	*/
	0x09, 0x01,		/* Usage (0x01)				*/
	0xa1, 0x01,		/* Collection (Application)		*/
	0x85, 0x24,		/*   Report ID (36)			*/
	0x09, 0x02,		/*   Usage (0x02)			*/
	0x15, 0x00,		/*   Logical Minimum (0)		*/
	0x26, 0xff, 0x00,	/*   Logical Maximum (255)		*/
	0x75, 0x08,		/*   Report Size (8)			*/
	0x95, 0x3f,		/*   Report Count (63)			*/
	0x81, 0x02,		/*   Input (Data,Var,Abs)		*/
	0x09, 0x03,		/*   Usage (0x03)			*/
	0x15, 0x00,		/*   Logical Minimum (0)		*/
	0x26, 0xff, 0x00,	/*   Logical Maximum (255)		*/
	0x75, 0x08,		/*   Report Size (8)			*/
	0x95, 0x3f,		/*   Report Count (63)			*/
	0x91, 0x02,		/*   Output (Data,Var,Abs)		*/
	0xc0,			/* End Collection			*/

	0x05, 0x0c,		/* Usage Page (Consumer)		*/
	0x09, 0x01,		/* Usage (Consumer Control)		*/
	0xa1, 0x01,		/* Collection (Application)		*/
	0x85, 0x48,		/*   Report ID (72)			*/
	0x09, 0xe9,		/*   Usage (Volume Increment)		*/
	0x09, 0xea,		/*   Usage (Volume Decrement)		*/
	0x09, 0xcd,		/*   Usage (Play/Pause)			*/
	0x09, 0xcd,		/*   Usage (Play/Pause)			*/
	0x09, 0xb6,		/*   Usage (Scan Previous Track)	*/
	0x09, 0xb5,		/*   Usage (Scan Next Track)		*/
	0x15, 0x00,		/*   Logical Minimum (0)		*/
	0x25, 0x01,		/*   Logical Maximum (1)		*/
	0x75, 0x01,		/*   Report Size (1)			*/
	0x95, 0x06,		/*   Report Count (6)			*/
	0x81, 0x02,		/*   Input (Data,Var,Abs)		*/
	0x95, 0x02,		/*   Report Count (2)			*/
	0x81, 0x01,		/*   Input (Cnst,Ary,Abs) -- padding	*/
	0xc0,			/* End Collection			*/
};

SEC(HID_BPF_RDESC_FIXUP)
int BPF_PROG(hid_fix_rdesc_pxn_cb1, struct hid_bpf_ctx *hctx)
{
	__u8 *data = hid_bpf_get_data(hctx, 0 /* offset */, HID_MAX_DESCRIPTOR_SIZE);

	if (!data)
		return 0; /* EPERM check */

	__builtin_memcpy(data, fixed_rdesc, sizeof(fixed_rdesc));

	return sizeof(fixed_rdesc);
}

/*
 * On the wire, report 1 is 6 bytes: report ID, 4 bytes of buttons, 1 byte of
 * hat. The fixed descriptor declares two further bytes for the dummy X/Y axes,
 * which the device never sends. Grow the report and centre them, so the axes
 * read as a stick at rest rather than pegged at zero.
 *
 * Returning a size from a HID_BPF_DEVICE_EVENT program resizes the report; the
 * kernel caps it at the allocated size, which is derived from the (already
 * fixed) report descriptor, so the two extra bytes are guaranteed to be there.
 */
#define CB1_REPORT_ID		0x01
#define CB1_REPORT_LEN		8
#define CB1_AXIS_CENTRE		0x80

SEC(HID_BPF_DEVICE_EVENT)
int BPF_PROG(pxn_cb1_fix_event, struct hid_bpf_ctx *hctx)
{
	__u8 *data = hid_bpf_get_data(hctx, 0 /* offset */, CB1_REPORT_LEN);

	if (!data)
		return 0; /* EPERM check */

	if (data[0] != CB1_REPORT_ID)
		return 0;

	data[6] = CB1_AXIS_CENTRE; /* X */
	data[7] = CB1_AXIS_CENTRE; /* Y */

	return CB1_REPORT_LEN;
}

HID_BPF_OPS(pxn_cb1) = {
	.hid_rdesc_fixup = (void *)hid_fix_rdesc_pxn_cb1,
	.hid_device_event = (void *)pxn_cb1_fix_event,
};

SEC("syscall")
int probe(struct hid_bpf_probe_args *ctx)
{
	/* The keyboard interface shares our VID/PID. Only claim the joystick
	 * interface: it is the one with a 124-byte descriptor beginning
	 * Usage Page (Generic Desktop), Usage (Joystick).
	 */
	ctx->retval = -EINVAL;

	if (ctx->rdesc_size != CB1_JOYSTICK_RDESC_SIZE)
		return 0;

	if (ctx->rdesc[0] != 0x05 || ctx->rdesc[1] != 0x01 ||
	    ctx->rdesc[2] != 0x09 || ctx->rdesc[3] != 0x04)
		return 0;

	/* Refuse if the descriptor no longer has the broken nested
	 * Collection(Application) at offset 8 -- i.e. someone already fixed it.
	 */
	if (ctx->rdesc[8] != 0xa1 || ctx->rdesc[9] != 0x01)
		return 0;

	ctx->retval = 0;

	return 0;
}

char _license[] SEC("license") = "GPL";
