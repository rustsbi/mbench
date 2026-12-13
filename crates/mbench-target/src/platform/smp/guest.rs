//! Mailbox adapter for the RFENCE guest fixture.

use core::sync::atomic::Ordering;

use mbench_core::record::FailReason;

use super::{HartSlot, HsmHartPool};
use crate::platform::rfnc_guest::{self, GuestContext, GuestState};

#[repr(usize)]
enum GuestOp {
    Begin,
    Select,
    Matches,
    Load,
    End,
}

impl GuestOp {
    const fn decode(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Begin),
            1 => Some(Self::Select),
            2 => Some(Self::Matches),
            3 => Some(Self::Load),
            4 => Some(Self::End),
            _ => None,
        }
    }
}

impl HsmHartPool {
    pub(in crate::platform) fn begin_guest_context(
        &mut self,
        slot: usize,
        context: GuestContext,
    ) -> Result<bool, FailReason> {
        let [hgatp, vsatp] = context.csr_values();
        self.probe_guest_worker(slot, [GuestOp::Begin as usize, hgatp, vsatp])
            .map(|result| result == 1)
    }

    pub(in crate::platform) fn select_guest_context(
        &mut self,
        slot: usize,
        context: GuestContext,
    ) -> Result<(), FailReason> {
        let [hgatp, vsatp] = context.csr_values();
        match self.probe_guest_worker(slot, [GuestOp::Select as usize, hgatp, vsatp])? {
            1 => Ok(()),
            _ => Err(FailReason::HardwareInconsistent),
        }
    }

    pub(in crate::platform) fn guest_context_matches(
        &mut self,
        slot: usize,
        context: GuestContext,
    ) -> Result<bool, FailReason> {
        let [hgatp, vsatp] = context.csr_values();
        self.probe_guest_worker(slot, [GuestOp::Matches as usize, hgatp, vsatp])
            .map(|result| result == 1)
    }

    pub(in crate::platform) fn load_guest_u32(&mut self, slot: usize) -> Result<u32, FailReason> {
        let value = self.probe_guest_worker(slot, [GuestOp::Load as usize, 0, 0])?;
        u32::try_from(value).map_err(|_| FailReason::VerificationMismatch)
    }

    pub(in crate::platform) fn end_guest_context(&mut self, slot: usize) -> Result<(), FailReason> {
        if self.probe_guest_worker(slot, [GuestOp::End as usize, 0, 0])? == 1 {
            Ok(())
        } else {
            self.mark_poisoned();
            Err(FailReason::HardwareInconsistent)
        }
    }
}

/// Owns the saved guest state of a single worker hart.
#[derive(Default)]
pub(super) struct GuestWorker {
    saved: Option<GuestState>,
    installed: Option<GuestState>,
}

impl GuestWorker {
    /// Called after the worker observes a new mailbox epoch with Acquire.
    pub(super) fn probe(&mut self, slot: &HartSlot) -> u64 {
        let operation = GuestOp::decode(slot.param0.load(Ordering::Relaxed));
        let has_saved_state = self.saved.is_some();
        let context = GuestContext::from_csr_values([
            slot.param1.load(Ordering::Relaxed),
            slot.param2.load(Ordering::Relaxed),
        ]);
        match (operation, has_saved_state) {
            (Some(GuestOp::Begin), false) => {
                // Retain the original state even if installation fails verification.
                self.saved = Some(rfnc_guest::read_state());
                let installed = rfnc_guest::install_context(context);
                self.installed = installed.then(rfnc_guest::read_state);
                u64::from(installed)
            }
            (Some(GuestOp::Select), true) => {
                let installed = rfnc_guest::install_context(context);
                self.installed = installed.then(rfnc_guest::read_state);
                u64::from(installed)
            }
            (Some(GuestOp::Matches), true) => {
                let Some(expected) = self.installed else {
                    return 0;
                };
                let actual = rfnc_guest::read_state();
                u64::from(actual == expected && actual.context() == context)
            }
            (Some(GuestOp::Load), true) => {
                rfnc_guest::load_fixture_value().map_or(u64::MAX, u64::from)
            }
            (Some(GuestOp::End), true) => {
                let restored = self.saved.is_some_and(rfnc_guest::restore_state);
                if restored {
                    self.saved = None;
                    self.installed = None;
                }
                u64::from(restored)
            }
            _ => 0,
        }
    }
}
