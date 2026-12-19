//! EIC7700X TRM table 3-132. WayEnable is the highest cache way, not a bit mask.

use core::{arch::asm, fmt::Write, ptr, sync::atomic::AtomicU32};

use dtoolkit::{
    Node, Property,
    fdt::{Fdt, FdtNode},
    standard::NodeStandard,
};

use super::Platform;

const CONFIG: *const u32 = ptr::without_provenance(0x0201_0000);
const WAY_ENABLE: *mut u32 = ptr::without_provenance_mut(0x0201_0008);

const SCRATCH_SIZE: usize = 8 << 20;
const SCRATCH_COMPAT: &str = "rustsbi,mbench-l3-scratch";

#[repr(align(64))]
pub(crate) struct Line(pub(crate) AtomicU32);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Config {
    target: Option<u32>,
    scratch: Option<usize>,
}

/// Only explicit DT requests opt a platform into cache controller accesses.
pub(super) fn discover(fdt: Fdt<'_>) -> Result<Option<Config>, &'static str> {
    let request = fdt
        .find_node("/chosen")
        .and_then(|node| node.property("rustsbi,eic7700-way-enable"));
    let reserved = fdt.find_node("/reserved-memory");
    let scratch = reserved.and_then(|parent| {
        parent
            .children()
            .find(|child| child.is_compatible(SCRATCH_COMPAT))
    });
    if request.is_none() && scratch.is_none() {
        return Ok(None);
    }
    // The SDK uses a family compatible shared by several SoCs.
    let root = fdt.root();
    if !(root.is_compatible("eswin,eic7700")
        || root.is_compatible("eswin,eic7700-sbc")
        || (root.is_compatible("eswin,eic7x")
            && matches!(root.model(), Ok(Some("ESWIN EIC7700 SBC A1")))))
    {
        return Err("unrecognized EIC7700 FDT");
    }
    let target = match request {
        None => None,
        Some(prop) => match prop.value_as::<u32>() {
            Ok(n @ (0 | 15)) => Some(n),
            _ => return Err("expected rustsbi,eic7700-way-enable = <0> or <15>"),
        },
    };
    let scratch = scratch.map(|node| scratch_base(fdt, node)).transpose()?;
    Ok(Some(Config { target, scratch }))
}

fn scratch_base(fdt: Fdt<'_>, node: FdtNode<'_>) -> Result<usize, &'static str> {
    const INVALID: &str = "invalid L3 scratch reservation";
    if node.property("no-map").is_none()
        || node.property("reusable").is_some()
        || !matches!(node.status(), Ok(dtoolkit::standard::Status::Okay))
    {
        return Err(INVALID);
    }
    let mut regs = node.reg().map_err(|_| INVALID)?.ok_or(INVALID)?;
    let reg = regs.next().ok_or(INVALID)?;
    let start = reg.address::<u64>().map_err(|_| INVALID)? as usize;
    let end = start.checked_add(SCRATCH_SIZE).ok_or(INVALID)?;
    if start == 0
        || !start.is_multiple_of(align_of::<Line>())
        || reg.size::<u64>().map_err(|_| INVALID)? != SCRATCH_SIZE as u64
        || regs.next().is_some()
    {
        return Err(INVALID);
    }
    let in_ram = fdt.root().children().any(|child| {
        child
            .property("device_type")
            .and_then(|p| p.value_as::<&str>().ok())
            == Some("memory")
            && child.reg().ok().flatten().is_some_and(|mut ranges| {
                ranges.any(|r| {
                    let (Ok(base), Ok(size)) = (r.address::<u64>(), r.size::<u64>()) else {
                        return false;
                    };
                    base <= start as u64
                        && base
                            .checked_add(size)
                            .is_some_and(|limit| end as u64 <= limit)
                })
            })
    });
    let overlaps =
        |addr: u64, size: u64| addr < end as u64 && addr.saturating_add(size) > start as u64;
    if !in_ram
        || overlaps(fdt.data().as_ptr() as u64, fdt.data().len() as u64)
        || fdt
            .memory_reservations()
            .any(|r| overlaps(r.address(), r.size()))
    {
        return Err(INVALID);
    }
    let parent = fdt.find_node("/reserved-memory").ok_or(INVALID)?;
    for other in parent.children() {
        if other.name() == node.name() {
            continue;
        }
        if let Some(mut regs) = other.reg().map_err(|_| INVALID)?
            && regs.any(|r| {
                overlaps(
                    r.address::<u64>().unwrap_or(0),
                    r.size::<u64>().unwrap_or(u64::MAX),
                )
            })
        {
            return Err(INVALID);
        }
    }
    Ok(start)
}

/// Called once on the BSP before calibration or worker startup.
pub(crate) fn configure(platform: &mut Platform, con: &mut impl Write) -> Result<(), &'static str> {
    let Some(Config { target, scratch }) = platform.info().eic7700_l3? else {
        return Ok(());
    };
    if let Some(base) = scratch {
        unsafe extern "C" {
            static __image_end: u8;
        }
        if base < ptr::addr_of!(__image_end) as usize
            && base + SCRATCH_SIZE > super::boot::LOAD_ADDR
        {
            return Err("L3 scratch overlaps the payload");
        }
    }
    // SAFETY: The EIC7700 DT request requires S-mode MMIO access to this
    // controller. Both aligned addresses are outside Rust memory.
    let (config, before) = unsafe { (CONFIG.read_volatile(), WAY_ENABLE.read_volatile()) };
    if config != 0x060a_1004 {
        return Err("unexpected L3 geometry");
    }
    if target == Some(0) && before != 0 {
        return Err("WayEnable cannot decrease, cold reset required");
    }
    if target == Some(15) && before < 15 {
        // SAFETY: Same MMIO contract. Order the partition change before readback
        // and all later memory traffic. Never issue a decreasing write.
        unsafe {
            asm!("fence iorw, iorw", options(nostack));
            WAY_ENABLE.write_volatile(15);
            asm!("fence iorw, iorw", options(nostack));
        }
    }
    // SAFETY: Same aligned, readable MMIO register as above.
    let after = unsafe { WAY_ENABLE.read_volatile() };
    let _ = writeln!(
        con,
        "[mbench] EIC7700 WayEnable={before:#x}->{after:#x} L3={} KiB",
        (after + 1) * 256
    );
    if after != target.unwrap_or(before) {
        return Err("WayEnable readback mismatch");
    }
    if let Some(base) = scratch {
        let p = ptr::with_exposed_provenance_mut::<Line>(base);
        let count = SCRATCH_SIZE / size_of::<Line>();
        // SAFETY: The bootloader dedicates this aligned, non-reusable DRAM
        // reservation exclusively to mbench. Initialize before borrowing it.
        platform.eic7700_l3_lines = unsafe {
            p.write_bytes(0, count);
            core::slice::from_raw_parts(p, count)
        };
    }
    Ok(())
}
