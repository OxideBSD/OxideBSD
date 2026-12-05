//! USB hub smoke test: the same Bulk-Only read as `usb_storage`, but with the stick behind a USB
//! hub (`scripts/qemu_runner.sh`'s `usb_hub` case sets `OXIDEBSD_QEMU_USB_HUB`). It exercises the
//! recursive enumeration in `sys/drivers/usb/enumerate.rs` -- the hub is addressed and configured,
//! and the device below it is addressed with a non-zero route string -- which `usb_storage`, on a
//! root port, does not. (QEMU's hub is Full-Speed, so this is a Full-Speed device behind a Full-
//! Speed hub; Transaction Translation, which needs a High-Speed hub, isn't reachable under QEMU.)
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use oxidebsd::boot::BootInfo;
use oxidebsd::drivers::usb;
use oxidebsd::limine_entry_point;
use oxidebsd::qemu::{QemuExitCode, exit_qemu};
use oxidebsd::serial_println;

limine_entry_point!(main);

const MARKER: &[u8] = b"OXIDEBSD_USB_TEST_SECTOR";

fn main(boot_info: &'static BootInfo) -> ! {
    let (mut mapper, mut frame_allocator) = oxidebsd::init(boot_info);
    let physical_memory_offset = x86_64::VirtAddr::new(boot_info.physical_memory_offset);

    usb::init(&mut frame_allocator, &mut mapper, physical_memory_offset);

    let mut buf = [0u8; 512];
    assert!(
        usb::read_first_storage_sectors(0, &mut buf),
        "usb_hub's runner should attach a usb-storage stick behind a hub that reads over BOT"
    );
    assert_eq!(
        &buf[..MARKER.len()],
        MARKER,
        "sector 0 marker, read through a hub"
    );
    serial_println!("usb_hub: READ(10) of sector 0 (device behind a hub) returned the marker");

    let mut buf1 = [0u8; 512];
    assert!(
        usb::read_first_storage_sectors(1, &mut buf1),
        "reading sector 1 behind a hub"
    );
    assert_eq!(&buf1[..MARKER.len()], MARKER, "sector 1 marker");
    assert_eq!(
        &buf1[MARKER.len()..MARKER.len() + 2],
        b"_1",
        "sector 1's suffix"
    );
    serial_println!("usb_hub: READ(10) of sector 1 verified distinct");

    exit_qemu(QemuExitCode::Success);
    oxidebsd::hlt_loop();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println!("usb_hub: PANIC: {}", info);
    exit_qemu(QemuExitCode::Failed);
    oxidebsd::hlt_loop();
}
