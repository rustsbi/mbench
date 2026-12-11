//! Guest translation fixture for end-to-end SBI RFENCE conformance checks.

use core::{
    arch::asm,
    sync::atomic::{AtomicUsize, Ordering},
};

use mbench_core::{
    check::{CheckCtx, CheckOutcome},
    engine::{HartCoordinator, ParallelSample},
    record::SkipReason,
};

use crate::{
    platform::{Platform, smp},
    sbi::{self, SbiError},
};

const PAGE_SIZE: usize = 4096;
const TABLE_ENTRIES: usize = PAGE_SIZE / size_of::<usize>();
const G_ROOT_ENTRIES: usize = 4 * TABLE_ENTRIES;
const GPA: usize = 0x4000_0000;
const VA: usize = 0x4000;
const VS_ROOT_GPA: usize = GPA + 2 * PAGE_SIZE;
const VS_MID_GPA: usize = GPA + 3 * PAGE_SIZE;
const VS_LEAF_GPA: usize = GPA + 4 * PAGE_SIZE;
const SV39_MODE: usize = 8 << 60;
const HGATP_VMID_SHIFT: usize = 44;
const VSATP_ASID_SHIFT: usize = 44;
const VMID: usize = 1;
const OTHER_VMID: usize = 2;
const ASID: usize = 1;
const OTHER_ASID: usize = 2;
const PTE_LEAF_USER_READ: usize = 0xd3;
const VALUE_A: u32 = 0x1234;
const VALUE_B: u32 = 0x5678;

#[repr(C, align(4096))]
struct PageTable([AtomicUsize; TABLE_ENTRIES]);

impl PageTable {
    const fn new() -> Self {
        Self([const { AtomicUsize::new(0) }; TABLE_ENTRIES])
    }
}

#[repr(C, align(16384))]
struct GuestRoot([AtomicUsize; G_ROOT_ENTRIES]);

#[repr(C, align(4096))]
struct DataPage(u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GuestContext {
    hgatp: usize,
    vsatp: usize,
}

impl GuestContext {
    const BARE: Self = Self { hgatp: 0, vsatp: 0 };

    pub(in crate::platform) fn from_csr_values([hgatp, vsatp]: [usize; 2]) -> Self {
        Self { hgatp, vsatp }
    }

    pub(in crate::platform) fn csr_values(self) -> [usize; 2] {
        [self.hgatp, self.vsatp]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::platform) struct GuestState {
    context: GuestContext,
    hstatus: usize,
}

enum GuestFence {
    Gvma,
    GvmaVmid,
    Vvma,
    VvmaAsid,
}

static G_ROOT: GuestRoot = GuestRoot([const { AtomicUsize::new(0) }; G_ROOT_ENTRIES]);
static G_MID: PageTable = PageTable::new();
static G_LEAF: PageTable = PageTable::new();
static VS_ROOT: PageTable = PageTable::new();
static VS_MID: PageTable = PageTable::new();
static VS_LEAF: PageTable = PageTable::new();
static PAGE_A: DataPage = DataPage(VALUE_A);
static PAGE_B: DataPage = DataPage(VALUE_B);
static FENCE_ROUNDS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

pub(crate) fn check(env: &mut Platform) -> CheckOutcome {
    let mut ctx = CheckCtx::new();
    let target_slot = 1;
    let target = Platform::hart_mask_single(env.hart_id(target_slot));
    if !env.info().has_h_ext {
        check_unsupported(&mut ctx, env.self_hart_mask(), target);
        return ctx.finish();
    }

    initialize_tables();
    let source_state = read_state();
    let source_installed = install_context(context(VMID, ASID));
    // VMID and ASID fields are WARL and may implement fewer bits than the fixture needs.
    if source_installed {
        match env
            .harts
            .begin_guest_context(target_slot, context(OTHER_VMID, OTHER_ASID))
        {
            Ok(true) => check_h_enabled(env, &mut ctx, target_slot, target),
            Ok(false) => {}
            Err(err) => ctx.record_fail("rfnc_guest_worker_context", err),
        }
        finish_target_context(env, &mut ctx, target_slot);
    }
    if !restore_state(source_state) {
        ctx.expect(false, "rfnc_guest_source_context_restore");
    }
    ctx.finish_or_skip(SkipReason::NoUsableResource)
}

fn check_h_enabled(
    env: &mut Platform,
    ctx: &mut CheckCtx,
    target_slot: usize,
    target: (usize, usize),
) {
    let (target_mask, target_base) = target;
    for (expected, [gvma, gvma_vmid, vvma, vvma_asid]) in [
        (
            context(OTHER_VMID, OTHER_ASID),
            [
                "rfnc_guest_paged_gvma",
                "rfnc_guest_paged_gvma_vmid",
                "rfnc_guest_paged_vvma",
                "rfnc_guest_paged_vvma_asid",
            ],
        ),
        (
            GuestContext::BARE,
            [
                "rfnc_guest_bare_gvma",
                "rfnc_guest_bare_gvma_vmid",
                "rfnc_guest_bare_vvma",
                "rfnc_guest_bare_vvma_asid",
            ],
        ),
    ] {
        if expected == GuestContext::BARE
            && let Err(err) = env.harts.select_guest_context(target_slot, expected)
        {
            ctx.record_fail("rfnc_guest_select_bare_context", err);
            return;
        }
        for (label, fence) in [
            (gvma, GuestFence::Gvma),
            (gvma_vmid, GuestFence::GvmaVmid),
            (vvma, GuestFence::Vvma),
            (vvma_asid, GuestFence::VvmaAsid),
        ] {
            let ret = match fence {
                GuestFence::Gvma => sbi::rfnc::remote_hfence_gvma(target_mask, target_base, 0, 0),
                GuestFence::GvmaVmid => {
                    sbi::rfnc::remote_hfence_gvma_vmid(target_mask, target_base, 0, 0, VMID)
                }
                GuestFence::Vvma => sbi::rfnc::remote_hfence_vvma(target_mask, target_base, 0, 0),
                GuestFence::VvmaAsid => {
                    sbi::rfnc::remote_hfence_vvma_asid(target_mask, target_base, 0, 0, ASID)
                }
            };
            check_success(ctx, ret, label);
            check_target_context(env, ctx, target_slot, expected, label);
        }
    }

    // RustSBI validates the VMID even with an empty target mask or range.
    if env.caps().impl_id == sbi_spec::base::impl_id::RUST_SBI {
        for (mask, label) in [
            (0, "rfnc_guest_invalid_vmid_empty_target"),
            (target_mask, "rfnc_guest_invalid_vmid_remote_target"),
        ] {
            ctx.expect_sbi_err(
                sbi::error_code(sbi::rfnc::remote_hfence_gvma_vmid(
                    mask,
                    target_base,
                    GPA,
                    0,
                    1 << 14,
                )),
                SbiError::InvalidParam.as_code(),
                label,
            );
        }
    }

    if let Err(err) = env
        .harts
        .select_guest_context(target_slot, context(VMID, ASID))
    {
        ctx.record_fail("rfnc_guest_select_visibility_context", err);
        return;
    }

    check_success(
        ctx,
        sbi::rfnc::remote_hfence_gvma(target_mask, target_base, 0, 0),
        "rfnc_guest_initial_gvma",
    );
    check_success(
        ctx,
        sbi::rfnc::remote_hfence_vvma(target_mask, target_base, 0, 0),
        "rfnc_guest_initial_vvma",
    );
    check_guest_value(env, ctx, target_slot, VALUE_A, "initial_translation");

    map_vs_page(GPA + PAGE_SIZE);
    check_success(
        ctx,
        sbi::rfnc::remote_hfence_vvma_asid(target_mask, target_base, VA, PAGE_SIZE, ASID),
        "rfnc_guest_vs_mapping_fence",
    );
    check_guest_value(env, ctx, target_slot, VALUE_B, "vs_mapping_visibility");

    map_vs_page(GPA);
    check_success(
        ctx,
        sbi::rfnc::remote_hfence_vvma(target_mask, target_base, VA, PAGE_SIZE),
        "rfnc_guest_vs_mapping_restore_fence",
    );
    check_guest_value(
        env,
        ctx,
        target_slot,
        VALUE_A,
        "vs_mapping_restore_visibility",
    );

    map_g_page(GPA, &raw const PAGE_B as usize);
    check_success(
        ctx,
        sbi::rfnc::remote_hfence_gvma(target_mask, target_base, GPA, PAGE_SIZE),
        "rfnc_guest_g_mapping_fence",
    );
    check_guest_value(env, ctx, target_slot, VALUE_B, "g_mapping_visibility");

    map_g_page(GPA, &raw const PAGE_A as usize);
    check_success(
        ctx,
        sbi::rfnc::remote_hfence_gvma_vmid(target_mask, target_base, GPA, PAGE_SIZE, VMID),
        "rfnc_guest_g_mapping_restore_fence",
    );
    check_guest_value(
        env,
        ctx,
        target_slot,
        VALUE_A,
        "g_mapping_restore_visibility",
    );
    check_target_context(
        env,
        ctx,
        target_slot,
        context(VMID, ASID),
        "rfnc_guest_visibility_csrs",
    );

    let mut samples = [ParallelSample::default(); 2];
    for round in &FENCE_ROUNDS {
        round.store(0, Ordering::Relaxed);
    }
    match env.run_parallel(2, 32, exchange_fences, &mut samples) {
        Ok(()) => {
            ctx.expect(
                samples.iter().all(|sample| sample.error_bits == 0),
                "rfnc_guest_simultaneous_remote_fences",
            );
        }
        Err(err) => ctx.record_fail("rfnc_guest_simultaneous_remote_fences", err),
    }
    check_target_context(
        env,
        ctx,
        target_slot,
        context(VMID, ASID),
        "rfnc_guest_exchange_target_csrs",
    );
}

fn exchange_fences(slot: usize, _parallel: usize, rounds: u64) -> ParallelSample {
    let peer = 1 - slot;
    let (mask, base) = Platform::hart_mask_single(smp::slot_hart_id(peer));
    let mut error_bits = 0;
    for round in 1..=rounds as usize {
        FENCE_ROUNDS[slot].store(round, Ordering::Release);
        while FENCE_ROUNDS[peer].load(Ordering::Acquire) < round {
            core::hint::spin_loop();
        }
        let ret = sbi::rfnc::remote_hfence_vvma_asid(mask, base, 0, 0, ASID);
        error_bits |= usize::from(sbi::error_code(ret) != 0);
    }
    ParallelSample {
        error_bits,
        ..ParallelSample::default()
    }
}

fn check_unsupported(ctx: &mut CheckCtx, local: (usize, usize), remote: (usize, usize)) {
    let expected = SbiError::NotSupported.as_code();
    for ((mask, base), [gvma, gvma_vmid, vvma, vvma_asid]) in [
        (
            (0, local.1),
            [
                "rfnc_guest_no_h_empty_gvma",
                "rfnc_guest_no_h_empty_gvma_vmid",
                "rfnc_guest_no_h_empty_vvma",
                "rfnc_guest_no_h_empty_vvma_asid",
            ],
        ),
        (
            local,
            [
                "rfnc_guest_no_h_self_gvma",
                "rfnc_guest_no_h_self_gvma_vmid",
                "rfnc_guest_no_h_self_vvma",
                "rfnc_guest_no_h_self_vvma_asid",
            ],
        ),
        (
            remote,
            [
                "rfnc_guest_no_h_remote_gvma",
                "rfnc_guest_no_h_remote_gvma_vmid",
                "rfnc_guest_no_h_remote_vvma",
                "rfnc_guest_no_h_remote_vvma_asid",
            ],
        ),
    ] {
        for start in [0, VA] {
            for (ret, label) in [
                (sbi::rfnc::remote_hfence_gvma(mask, base, start, 0), gvma),
                (
                    sbi::rfnc::remote_hfence_gvma_vmid(mask, base, start, 0, 0),
                    gvma_vmid,
                ),
                (sbi::rfnc::remote_hfence_vvma(mask, base, start, 0), vvma),
                (
                    sbi::rfnc::remote_hfence_vvma_asid(mask, base, start, 0, 0),
                    vvma_asid,
                ),
            ] {
                ctx.expect_sbi_err(sbi::error_code(ret), expected, label);
            }
        }
    }
}

fn check_success(ctx: &mut CheckCtx, ret: sbi::SbiRet, label: &'static str) {
    ctx.expect_sbi_err(sbi::error_code(ret), 0, label);
}

fn check_target_context(
    env: &mut Platform,
    ctx: &mut CheckCtx,
    target_slot: usize,
    expected: GuestContext,
    label: &'static str,
) {
    ctx.expect(
        read_context() == context(VMID, ASID),
        "rfnc_guest_source_csrs",
    );
    match env.harts.guest_context_matches(target_slot, expected) {
        Ok(matches) => {
            ctx.expect(matches, label);
        }
        Err(err) => ctx.record_fail(label, err),
    }
}

fn check_guest_value(
    env: &mut Platform,
    ctx: &mut CheckCtx,
    target_slot: usize,
    expected: u32,
    label: &'static str,
) {
    match env.harts.load_guest_u32(target_slot) {
        Ok(value) => {
            ctx.expect(value == expected, label);
        }
        Err(err) => ctx.record_fail(label, err),
    }
}

fn finish_target_context(env: &mut Platform, ctx: &mut CheckCtx, target_slot: usize) {
    if let Err(err) = env.harts.end_guest_context(target_slot) {
        ctx.record_fail("rfnc_guest_restore_target_context", err);
    }
}

fn initialize_tables() {
    G_ROOT.0[GPA >> 30].store(ppn_field(&raw const G_MID as usize) | 1, Ordering::Relaxed);
    G_MID.0[0].store(ppn_field(&raw const G_LEAF as usize) | 1, Ordering::Relaxed);
    map_g_page(GPA, &raw const PAGE_A as usize);
    map_g_page(GPA + PAGE_SIZE, &raw const PAGE_B as usize);
    // The G-stage maps both the data and each page used by the VS-stage walk.
    map_g_page(VS_ROOT_GPA, &raw const VS_ROOT as usize);
    map_g_page(VS_MID_GPA, &raw const VS_MID as usize);
    map_g_page(VS_LEAF_GPA, &raw const VS_LEAF as usize);
    VS_ROOT.0[0].store(ppn_field(VS_MID_GPA) | 1, Ordering::Relaxed);
    VS_MID.0[0].store(ppn_field(VS_LEAF_GPA) | 1, Ordering::Relaxed);
    map_vs_page(GPA);
    core::sync::atomic::fence(Ordering::SeqCst);
}

fn map_vs_page(gpa: usize) {
    VS_LEAF.0[VA / PAGE_SIZE].store(ppn_field(gpa) | PTE_LEAF_USER_READ, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
}

fn map_g_page(gpa: usize, host_addr: usize) {
    let index = (gpa - GPA) / PAGE_SIZE;
    G_LEAF.0[index].store(ppn_field(host_addr) | PTE_LEAF_USER_READ, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
}

const fn ppn_field(address: usize) -> usize {
    (address >> 12) << 10
}

fn context(vmid: usize, asid: usize) -> GuestContext {
    GuestContext {
        hgatp: SV39_MODE | (vmid << HGATP_VMID_SHIFT) | ((&raw const G_ROOT as usize) >> 12),
        vsatp: SV39_MODE | (asid << VSATP_ASID_SHIFT) | (VS_ROOT_GPA >> 12),
    }
}

pub(in crate::platform) fn read_context() -> GuestContext {
    let (hgatp, vsatp): (usize, usize);
    // SAFETY: These hypervisor CSRs are read only on a hart whose H extension was
    // reported by the platform, and the caller keeps execution in HS/M mode.
    unsafe { asm!("csrr {0}, hgatp", "csrr {1}, vsatp", out(reg) hgatp, out(reg) vsatp) };
    GuestContext { hgatp, vsatp }
}

pub(in crate::platform) fn read_state() -> GuestState {
    let (hgatp, vsatp, hstatus): (usize, usize, usize);
    // SAFETY: The caller runs only on a hart with H support and in HS/M mode.
    unsafe {
        asm!(
            "csrr {0}, hgatp",
            "csrr {1}, vsatp",
            "csrr {2}, hstatus",
            out(reg) hgatp,
            out(reg) vsatp,
            out(reg) hstatus,
        );
    }
    GuestState {
        context: GuestContext { hgatp, vsatp },
        hstatus,
    }
}

pub(in crate::platform) fn install_context(context: GuestContext) -> bool {
    // SAFETY: The caller has established H support, runs in HS/M mode with no
    // guest executing on this hart, and supplies fixture-owned aligned roots.
    unsafe {
        asm!(
            ".option push",
            ".option arch, +h",
            "csrw vsatp, zero",
            "csrw hgatp, {hgatp}",
            "hfence.gvma x0, x0",
            "csrw vsatp, {vsatp}",
            "hfence.vvma x0, x0",
            "csrr t0, hstatus",
            "andi t0, t0, -257",
            "csrw hstatus, t0",
            ".option pop",
            hgatp = in(reg) context.hgatp,
            vsatp = in(reg) context.vsatp,
            out("t0") _,
            options(nostack),
        );
    }
    let state = read_state();
    state.context == context && state.hstatus & (1 << 8) == 0
}

pub(in crate::platform) fn restore_state(state: GuestState) -> bool {
    let context_restored = install_context(state.context);
    // SAFETY: H remains present and `state.hstatus` was read from this same hart
    // before the fixture changed it; all other guest context has been restored.
    unsafe { asm!("csrw hstatus, {0}", in(reg) state.hstatus, options(nostack)) };
    context_restored && read_state() == state
}

/// Reads the fixture's data using the installed VS/G-stage translations.
pub(in crate::platform) fn load_fixture_value() -> Option<u32> {
    if read_context() != context(VMID, ASID) {
        return None;
    }
    let value: usize;
    // SAFETY: The worker has H, is in HS mode, and has the fixture's caller
    // context installed. Only the BSP changes the tables, between completed
    // mailbox commands. VA is aligned and can only map to PAGE_A or PAGE_B.
    unsafe {
        asm!(
            ".option push",
            ".option arch, +h",
            "csrr t0, hstatus",
            "andi t1, t0, -257",
            "csrw hstatus, t1",
            "hlv.wu {value}, ({address})",
            "csrw hstatus, t0",
            ".option pop",
            value = out(reg) value,
            address = in(reg) VA,
            out("t0") _,
            out("t1") _,
            options(nostack, readonly),
        );
    }
    Some(value as u32)
}
