//! Shared device enumeration for `super`: bring a device on a root port from Default to Addressed
//! and read its descriptors, so the port loop can inspect what it is before committing to a driver
//! (`hid_keyboard::finish`, `storage::finish`). Doing this once per port -- rather than letting
//! each driver enable its own slot and address the device -- is what lets a keyboard and a mass-
//! storage stick share one code path, and avoids leaving a slot that still owns the port when the
//! first guess is wrong.

//!
//! Everything a device says about itself is hostile input (THREAT_MODEL.md: a malicious stick or
//! hub is a classic physical attack): descriptor fields are validated before use, one controller's
//! enumeration runs on a fixed [`Budget`] of devices and time, and a slot that never becomes a
//! usable device is disabled again ([`release`]), so a misbehaving device can't exhaust the
//! controller's slots.

use alloc::vec::Vec;

use x86_64::structures::paging::{FrameAllocator, FrameDeallocator, PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr};

use super::xhci::{
    EndpointType, SlotContext, TrbRing, Xhci, alloc_zeroed_page, write_endpoint_context,
    write_input_control_context, write_slot_context,
};
use crate::serial_println;

// Standard USB requests and descriptor types (USB 2.0 §9.4).
const REQ_GET_DESCRIPTOR: u8 = 0x06;
const DESC_TYPE_DEVICE: u16 = 1 << 8;
const DESC_TYPE_CONFIGURATION: u16 = 2 << 8;
const BM_STD_DEV_TO_HOST: u8 = 0x80;

/// A device brought up to the Addressed state, with its full configuration descriptor read. The
/// slot, its ep0 transfer ring and input-context page are kept for a driver's `finish` step
/// (`SET_CONFIGURATION` and endpoint setup), which happens on this same slot -- no re-addressing.
pub(crate) struct EnumeratedDevice {
    pub(crate) slot_id: u8,
    pub(crate) speed: u8,
    pub(crate) port: u8,
    pub(crate) input_virt: VirtAddr,
    pub(crate) input_phys: PhysAddr,
    pub(crate) ep0_ring: TrbRing,
    pub(crate) config: Vec<u8>,
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    /// The Slot Context this device was addressed with (route string, speed, root port, TT). A
    /// driver's `finish` reuses it, bumping only `context_entries` as it adds endpoints.
    pub(crate) slot: SlotContext,
    /// The device's `bDeviceClass` (9 == hub), for the caller to recurse into hubs.
    pub(crate) device_class: u8,
    /// The pages the controller owns for this slot (input context, output context, ep0 ring),
    /// freed by [`release`] once the slot is disabled.
    pages: [PhysAddr; 3],
}

/// The most devices (hubs included) one controller's enumeration will address. Bounds the slots,
/// pages and time a hostile tree of fake hubs can consume; well past any real desk (MaxSlots is
/// often 32 or 64 anyway).
const MAX_DEVICES: u32 = 64;

/// The wall-clock time one controller's enumeration may take, after which remaining hub ports are
/// skipped. A real hub port costs ~20 ms when empty and well under a second when populated; a
/// hostile one can make each port cost the full 500 ms reset timeout.
const ENUM_BUDGET_MS: u64 = 10_000;

/// What one controller's enumeration may still spend: devices and time ([`MAX_DEVICES`],
/// [`ENUM_BUDGET_MS`]). Created once per controller, threaded through [`walk`].
pub(crate) struct Budget {
    devices_left: u32,
    deadline: u64,
    exhausted_logged: bool,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self {
            devices_left: MAX_DEVICES,
            deadline: crate::cpu::tsc::now() + crate::cpu::tsc::ms_to_cycles(ENUM_BUDGET_MS),
            exhausted_logged: false,
        }
    }

    /// Whether time remains (logging once when it doesn't).
    fn has_time(&mut self) -> bool {
        if crate::cpu::tsc::now() <= self.deadline {
            return true;
        }
        self.exhausted("time");
        false
    }

    /// Takes one device from the budget, or false (logged once) if it's spent.
    fn take_device(&mut self) -> bool {
        if !self.has_time() {
            return false;
        }
        if self.devices_left == 0 {
            self.exhausted("device count");
            return false;
        }
        self.devices_left -= 1;
        true
    }

    fn exhausted(&mut self, what: &str) {
        if !self.exhausted_logged {
            self.exhausted_logged = true;
            serial_println!(
                "[usb] enumeration budget ({}) spent -- remaining devices on this controller are ignored",
                what
            );
        }
    }
}

/// Disables `slot_id` and frees `pages` (pages the controller may have referenced for it). If the
/// controller never confirms Disable Slot it may still DMA into them, so they are leaked instead.
fn abandon(
    controller: &mut Xhci,
    frame_allocator: &mut impl FrameDeallocator<Size4KiB>,
    slot_id: u8,
    pages: &[PhysAddr],
) {
    if controller.disable_slot(slot_id) {
        for &p in pages {
            // SAFETY: allocated for this slot only, and the controller has let go of the slot.
            unsafe { frame_allocator.deallocate_frame(PhysFrame::containing_address(p)) };
        }
    } else {
        serial_println!(
            "[usb] slot {}: Disable Slot failed -- leaking its {} pages",
            slot_id,
            pages.len()
        );
    }
}

/// Gives back an enumerated device no driver took (or a hub that couldn't be used): disables its
/// slot and frees the pages [`enumerate`] allocated. Pages a driver's failed `finish` allocated are
/// not tracked here and stay leaked -- bounded by the [`Budget`].
pub(crate) fn release(
    controller: &mut Xhci,
    frame_allocator: &mut impl FrameDeallocator<Size4KiB>,
    dev: EnumeratedDevice,
) {
    abandon(controller, frame_allocator, dev.slot_id, &dev.pages);
}

/// The default control-endpoint max packet size for a Port Speed ID (xHCI Table 5-12 / the USB
/// specs): SuperSpeed 512, High 64, Low/Full 8 -- a Full-Speed device's real value is refined from
/// its descriptor below.
fn initial_ep0_max_packet(speed: u8) -> u16 {
    match speed {
        4 => 512,
        3 => 64,
        _ => 8,
    }
}

/// Enables a slot for the device on `port` (already reset, with the given Port Speed ID), sets up
/// its control endpoint, addresses it, and reads its device and configuration descriptors. `None`
/// (logged) on any failure, with the slot disabled again and its pages freed ([`abandon`]). Uses
/// synchronous control transfers -- the Event Ring has no service owner yet during boot
/// enumeration.
pub(crate) fn enumerate(
    controller: &mut Xhci,
    frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    phys_mem_offset: VirtAddr,
    root_port: u8,
    route_string: u32,
    speed: u8,
    tt: Option<(u8, u8)>,
) -> Option<EnumeratedDevice> {
    let slot_id = controller.enable_slot()?;
    let mut pages = Vec::new();
    let dev = enumerate_slot(
        controller,
        frame_allocator,
        phys_mem_offset,
        slot_id,
        &mut pages,
        root_port,
        route_string,
        speed,
        tt,
    );
    if dev.is_none() {
        abandon(controller, frame_allocator, slot_id, &pages);
    }
    dev
}

/// [`enumerate`]'s body, on an enabled `slot_id`: every page it allocates is pushed to `pages`
/// first, so a failure anywhere can give them all back.
#[allow(clippy::too_many_arguments)]
fn enumerate_slot(
    controller: &mut Xhci,
    frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    phys_mem_offset: VirtAddr,
    slot_id: u8,
    pages: &mut Vec<PhysAddr>,
    root_port: u8,
    route_string: u32,
    speed: u8,
    tt: Option<(u8, u8)>,
) -> Option<EnumeratedDevice> {
    let mut page = || {
        let p = alloc_zeroed_page(frame_allocator, phys_mem_offset)?;
        pages.push(p.1);
        Some(p)
    };
    let (input_virt, input_phys) = page()?;
    let (_, output_phys) = page()?;
    let (ep0_virt, ep0_phys) = page()?;
    let (desc_virt, desc_phys) = page()?;
    let mut ep0_ring = TrbRing::new(ep0_virt, ep0_phys);

    // Route string, speed and root port stay fixed for this device; a Full/Low-Speed device
    // behind a High-Speed hub also records that hub's Transaction Translator.
    let mut slot = SlotContext::new(route_string, speed, root_port);
    if let Some((hub_slot, hub_port)) = tt {
        slot.tt(hub_slot, hub_port);
    }

    write_input_control_context(input_virt, (1 << 0) | (1 << 1), 0);
    write_slot_context(input_virt + 32, &slot);
    write_endpoint_context(
        input_virt + 64,
        EndpointType::Control,
        initial_ep0_max_packet(speed),
        0,
        ep0_ring.initial_dequeue_pointer(),
    );
    controller.set_dcbaa_entry(slot_id, output_phys);
    if !controller.address_device(slot_id, input_phys) {
        serial_println!(
            "[usb] port {} (route {:#x}): Address Device failed",
            root_port,
            route_string
        );
        return None;
    }

    // First 8 bytes of the device descriptor -- enough to learn a Full-Speed device's real
    // bMaxPacketSize0 (Low/High/SuperSpeed use the spec-fixed value already applied above).
    controller.control_transfer_in(
        &mut ep0_ring,
        slot_id,
        BM_STD_DEV_TO_HOST,
        REQ_GET_DESCRIPTOR,
        DESC_TYPE_DEVICE,
        0,
        Some((desc_phys, 8)),
    )?;
    if speed == 1 {
        let real_max_packet = unsafe { core::ptr::read_volatile(desc_virt.as_ptr::<u8>().add(7)) };
        if !matches!(real_max_packet, 8 | 16 | 32 | 64) {
            // USB 2.0 9.6.1: only these are legal at Full Speed. Anything else is a broken or
            // hostile device; keep the safe initial value rather than program garbage.
            serial_println!(
                "[usb] port {}: illegal bMaxPacketSize0 {} -- keeping {}",
                root_port,
                real_max_packet,
                initial_ep0_max_packet(speed)
            );
        } else if real_max_packet as u16 != initial_ep0_max_packet(speed) {
            write_input_control_context(input_virt, 1 << 1, 0);
            write_endpoint_context(
                input_virt + 64,
                EndpointType::Control,
                real_max_packet as u16,
                0,
                ep0_ring.initial_dequeue_pointer(),
            );
            if !controller.evaluate_context(slot_id, input_phys) {
                serial_println!(
                    "[usb] port {}: Evaluate Context (ep0 max packet) failed -- using the initial guess",
                    root_port
                );
            }
        }
    }

    // Full 18-byte device descriptor.
    controller.control_transfer_in(
        &mut ep0_ring,
        slot_id,
        BM_STD_DEV_TO_HOST,
        REQ_GET_DESCRIPTOR,
        DESC_TYPE_DEVICE,
        0,
        Some((desc_phys, 18)),
    )?;
    let vendor = unsafe { core::ptr::read_volatile(desc_virt.as_ptr::<u16>().add(4)) };
    let product = unsafe { core::ptr::read_volatile(desc_virt.as_ptr::<u16>().add(5)) };
    let device_class = unsafe { core::ptr::read_volatile(desc_virt.as_ptr::<u8>().add(4)) };

    // Configuration descriptor: a 9-byte header (for wTotalLength), then the whole thing.
    controller.control_transfer_in(
        &mut ep0_ring,
        slot_id,
        BM_STD_DEV_TO_HOST,
        REQ_GET_DESCRIPTOR,
        DESC_TYPE_CONFIGURATION,
        0,
        Some((desc_phys, 9)),
    )?;
    let total_len = unsafe { core::ptr::read_volatile(desc_virt.as_ptr::<u16>().add(1)) };
    let read_len = (total_len as usize).clamp(9, 4096) as u16;
    let got = controller.control_transfer_in(
        &mut ep0_ring,
        slot_id,
        BM_STD_DEV_TO_HOST,
        REQ_GET_DESCRIPTOR,
        DESC_TYPE_CONFIGURATION,
        0,
        Some((desc_phys, read_len)),
    )?;
    // Only what the device actually sent: a short reply must not hand the parsers stale bytes.
    let config_len = got.min(read_len as usize);
    let config =
        unsafe { core::slice::from_raw_parts(desc_virt.as_ptr::<u8>(), config_len) }.to_vec();

    serial_println!(
        "[usb] port {} (route {:#x}): device VID:PID {:04x}:{:04x}, {} byte config descriptor",
        root_port,
        route_string,
        vendor,
        product,
        config_len
    );

    // The descriptor page was only a bounce buffer, and every transfer into it has completed.
    let desc_page = pages.pop()?;
    debug_assert_eq!(desc_page, desc_phys);
    // SAFETY: nothing references the page any more (see above).
    unsafe { frame_allocator.deallocate_frame(PhysFrame::containing_address(desc_page)) };

    Some(EnumeratedDevice {
        slot_id,
        speed,
        port: root_port,
        input_virt,
        input_phys,
        ep0_ring,
        config,
        vendor,
        product,
        slot,
        device_class,
        pages: [input_phys, output_phys, ep0_phys],
    })
}

// --- USB hubs (USB 2.0 ch. 11, xHCI 4.6.6 for the hub Slot Context) ------------------------------

// Hub class control requests and port/hub features.
const DESC_HUB: u16 = 0x29; // USB 2.0 hub class descriptor
const DESC_HUB_SS: u16 = 0x2A; // SuperSpeed hub class descriptor
const REQ_GET_STATUS: u8 = 0x00;
const REQ_CLEAR_FEATURE: u8 = 0x01;
const REQ_SET_FEATURE: u8 = 0x03;
const REQ_SET_HUB_DEPTH: u8 = 0x0C;
const BM_CLASS_DEV_IN: u8 = 0xA0; // class request to the hub device, device-to-host
const BM_CLASS_DEV_OUT: u8 = 0x20; // ... host-to-device
const BM_CLASS_PORT_IN: u8 = 0xA3; // class request to a port (the "other" recipient), d2h
const BM_CLASS_PORT_OUT: u8 = 0x23; // ... h2d
const PORT_RESET: u16 = 4;
const PORT_POWER: u16 = 8;
const C_PORT_CONNECTION: u16 = 16;
const C_PORT_RESET: u16 = 20;

/// The deepest hub tier the 20-bit route string can address (5 nibbles, USB's own maximum).
const MAX_TIER: u32 = 5;

/// The most downstream ports a hub can have that a route string nibble can name (xHCI 8.9; USB
/// 3's own hub limit). A USB 2.0 hub descriptor's `bNbrPorts` may claim up to 255.
const MAX_HUB_PORTS: u8 = 15;

fn delay_ms(ms: u64) {
    let deadline = crate::cpu::tsc::now() + crate::cpu::tsc::ms_to_cycles(ms);
    while crate::cpu::tsc::now() < deadline {
        core::hint::spin_loop();
    }
}

/// Reads a hub's port `port` status (`wPortStatus`, `wPortChange`) via GET_STATUS into the shared
/// status page.
fn port_status(
    controller: &mut Xhci,
    dev: &mut EnumeratedDevice,
    port: u8,
    status_phys: PhysAddr,
    status_virt: VirtAddr,
) -> Option<(u16, u16)> {
    controller.control_transfer_in(
        &mut dev.ep0_ring,
        dev.slot_id,
        BM_CLASS_PORT_IN,
        REQ_GET_STATUS,
        0,
        port as u16,
        Some((status_phys, 4)),
    )?;
    let s = unsafe { core::ptr::read_volatile(status_virt.as_ptr::<u16>()) };
    let c = unsafe { core::ptr::read_volatile(status_virt.as_ptr::<u16>().add(1)) };
    Some((s, c))
}

fn port_feature(
    controller: &mut Xhci,
    dev: &mut EnumeratedDevice,
    set: bool,
    feature: u16,
    port: u8,
) -> bool {
    controller
        .control_transfer_in(
            &mut dev.ep0_ring,
            dev.slot_id,
            BM_CLASS_PORT_OUT,
            if set {
                REQ_SET_FEATURE
            } else {
                REQ_CLEAR_FEATURE
            },
            feature,
            port as u16,
            None,
        )
        .is_some()
}

/// Marks an addressed device as a hub in its Slot Context and reads its hub descriptor: the number
/// of downstream ports, or `None` on failure. A SuperSpeed hub is also told its depth (for route-
/// string routing). Single-TT operation -- a High-Speed hub's Transaction Translator still serves
/// one Full/Low-Speed device at a time, which is all this needs (multi-TT is a throughput
/// refinement, not required for correctness).
fn configure_hub(
    controller: &mut Xhci,
    dev: &mut EnumeratedDevice,
    tier: u32,
    status_phys: PhysAddr,
    status_virt: VirtAddr,
) -> Option<u8> {
    let superspeed = dev.speed == 4;
    let desc_type = if superspeed { DESC_HUB_SS } else { DESC_HUB };
    let got = controller.control_transfer_in(
        &mut dev.ep0_ring,
        dev.slot_id,
        BM_CLASS_DEV_IN,
        REQ_GET_DESCRIPTOR,
        desc_type << 8,
        0,
        Some((status_phys, 8)),
    )?;
    let bytes = unsafe { core::slice::from_raw_parts(status_virt.as_ptr::<u8>(), 8) };
    // bLength, bDescriptorType, bNbrPorts, wHubCharacteristics: at least 5 bytes, of our type.
    if got < 5 || bytes[0] < 7 || bytes[1] != desc_type as u8 {
        serial_println!(
            "[usb] hub on port {} route {:#x}: malformed hub descriptor ({} bytes, type {:#x})",
            dev.port,
            dev.slot.route_string,
            got,
            bytes[1]
        );
        return None;
    }
    let num_ports = if bytes[2] > MAX_HUB_PORTS {
        serial_println!(
            "[usb] hub on port {} route {:#x} claims {} ports -- only the first {} are routable",
            dev.port,
            dev.slot.route_string,
            bytes[2],
            MAX_HUB_PORTS
        );
        MAX_HUB_PORTS
    } else {
        bytes[2]
    };
    let characteristics = bytes[3] as u16 | ((bytes[4] as u16) << 8);
    let ttt = ((characteristics >> 5) & 0x3) as u8;

    if superspeed
        && controller
            .control_transfer_in(
                &mut dev.ep0_ring,
                dev.slot_id,
                BM_CLASS_DEV_OUT,
                REQ_SET_HUB_DEPTH,
                tier as u16,
                0,
                None,
            )
            .is_none()
    {
        return None;
    }

    // Configure Endpoint with only the Slot Context updated: set the Hub bit, port count and (for
    // a High-Speed hub) the TT think time.
    write_input_control_context(dev.input_virt, 1 << 0, 0);
    let mut slot = dev.slot;
    slot.hub = true;
    slot.num_ports = num_ports;
    slot.ttt = if dev.speed == 3 { ttt } else { 0 };
    write_slot_context(dev.input_virt + 32, &slot);
    if !controller.configure_endpoint(dev.slot_id, dev.input_phys) {
        serial_println!(
            "[usb] hub on port {} route {:#x}: Configure Endpoint (hub) failed",
            dev.port,
            dev.slot.route_string
        );
        return None;
    }
    Some(num_ports)
}

/// Powers on, resets and reads the speed of hub port `port`; the Port Speed ID of the device
/// there, or `None` if nothing's connected or it never enabled.
fn power_reset_port(
    controller: &mut Xhci,
    dev: &mut EnumeratedDevice,
    port: u8,
    status_phys: PhysAddr,
    status_virt: VirtAddr,
) -> Option<u8> {
    let superspeed = dev.speed == 4;
    port_feature(controller, dev, true, PORT_POWER, port);
    delay_ms(20); // power-on settle
    let (status, _) = port_status(controller, dev, port, status_phys, status_virt)?;
    if status & 1 == 0 {
        return None; // not connected
    }
    if !port_feature(controller, dev, true, PORT_RESET, port) {
        return None;
    }
    let deadline = crate::cpu::tsc::now() + crate::cpu::tsc::ms_to_cycles(500);
    loop {
        let (_, change) = port_status(controller, dev, port, status_phys, status_virt)?;
        if change & (1 << 4) != 0 {
            break; // C_PORT_RESET
        }
        if crate::cpu::tsc::now() > deadline {
            serial_println!("[usb] hub port {}: reset never completed", port);
            return None;
        }
        core::hint::spin_loop();
    }
    port_feature(controller, dev, false, C_PORT_RESET, port);
    port_feature(controller, dev, false, C_PORT_CONNECTION, port);

    let (status, _) = port_status(controller, dev, port, status_phys, status_virt)?;
    if status & 2 == 0 {
        return None; // not enabled
    }
    // Port Speed ID: a SuperSpeed hub's ports are SuperSpeed; a USB 2.0 hub reports low/high via
    // wPortStatus bits 9/10, otherwise Full.
    let speed = if superspeed {
        4
    } else if status & (1 << 9) != 0 {
        2 // low
    } else if status & (1 << 10) != 0 {
        3 // high
    } else {
        1 // full
    };
    Some(speed)
}

/// Enumerates the device at `route_string`/`speed` on `root_port`, and if it's a hub, configures
/// it and recurses into each populated downstream port, extending the route string a nibble per
/// tier. Leaf devices (not hubs) are pushed to `out` for a driver's `finish`. `hs_tt` is the
/// High-Speed hub (slot, port) serving Transaction Translation for a Full/Low-Speed device below
/// it, carried down the tree. Every device and hub port is charged to `budget`; a hub that can't
/// be used is released. A working hub keeps its slot (the devices below route through it) and its
/// status page (a timed-out request on its ep0 may still complete into it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk(
    controller: &mut Xhci,
    frame_allocator: &mut (impl FrameAllocator<Size4KiB> + FrameDeallocator<Size4KiB>),
    phys_mem_offset: VirtAddr,
    budget: &mut Budget,
    root_port: u8,
    route_string: u32,
    tier: u32,
    hs_tt: Option<(u8, u8)>,
    speed: u8,
    out: &mut Vec<EnumeratedDevice>,
) {
    if tier > MAX_TIER || !budget.take_device() {
        return;
    }
    // A Full/Low-Speed device talks through the nearest High-Speed hub's Transaction Translator.
    let tt = if speed == 1 || speed == 2 {
        hs_tt
    } else {
        None
    };
    let Some(mut dev) = enumerate(
        controller,
        frame_allocator,
        phys_mem_offset,
        root_port,
        route_string,
        speed,
        tt,
    ) else {
        return;
    };
    if dev.device_class != 9 {
        out.push(dev);
        return;
    }
    if tier >= MAX_TIER {
        serial_println!(
            "[usb] hub on port {} route {:#x} is too deep -- its ports are unreachable",
            root_port,
            route_string
        );
        release(controller, frame_allocator, dev);
        return;
    }
    let Some((status_virt, status_phys)) = alloc_zeroed_page(frame_allocator, phys_mem_offset)
    else {
        release(controller, frame_allocator, dev);
        return;
    };
    let Some(num_ports) = configure_hub(controller, &mut dev, tier, status_phys, status_virt)
    else {
        let [a, b, c] = dev.pages;
        abandon(controller, frame_allocator, dev.slot_id, &[a, b, c, status_phys]);
        return;
    };
    serial_println!(
        "[usb] hub on port {} route {:#x}: {} downstream ports",
        root_port,
        route_string,
        num_ports
    );
    for p in 1..=num_ports {
        if !budget.has_time() {
            return;
        }
        let Some(child_speed) = power_reset_port(controller, &mut dev, p, status_phys, status_virt)
        else {
            continue;
        };
        // `p <= MAX_HUB_PORTS`, so it fits the nibble (configure_hub clamps).
        let child_route = route_string | ((p as u32) << (4 * tier));
        // A High-Speed hub is the TT for Full/Low-Speed devices below it; otherwise the TT above
        // (if any) still serves them.
        let child_tt = if dev.speed == 3 {
            Some((dev.slot_id, p))
        } else {
            hs_tt
        };
        walk(
            controller,
            frame_allocator,
            phys_mem_offset,
            budget,
            root_port,
            child_route,
            tier + 1,
            child_tt,
            child_speed,
            out,
        );
    }
}
