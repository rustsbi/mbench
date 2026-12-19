//! Single-hart dependent loads with one link per EIC7700 cache line.

use core::sync::atomic::Ordering::Relaxed;

use mbench_core::{
    engine::{BatchOutcome, BenchFlags, BenchMeta, BenchRun, BenchSpec, FinishedBench},
    record::BenchGroup,
};

use crate::{
    mbench_loop,
    platform::{Platform, eic7700::Line},
};

const LINES_PER_KIB: usize = 1024 / size_of::<Line>();

pub(super) static SPECS: &[BenchSpec<Platform>] = &[
    spec::<128>("baseline/eic7700/128k"),
    spec::<2048>("baseline/eic7700/2m"),
    spec::<8192>("baseline/eic7700/8m"),
];

const fn spec<const KIB: usize>(id: &'static str) -> BenchSpec<Platform> {
    BenchSpec {
        meta: BenchMeta {
            id,
            group: BenchGroup::Baseline,
            unit: "load",
            required_ext: None,
            min_harts: 1,
            flags: BenchFlags::empty(),
            max_batch_iters: Some(4),
        },
        run: chase::<KIB>,
    }
}

// Inserting each new line after a pseudo-random predecessor preserves a
// single cycle. Reset the seed for identical layouts across cold boots.
fn link(lines: &[Line]) {
    let mut seed = 0x1234_5678_u32;
    lines[0].0.store(0, Relaxed);
    for i in 1..lines.len() {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let prev = &lines[seed as usize % i].0;
        lines[i].0.store(prev.load(Relaxed), Relaxed);
        prev.store(i as u32, Relaxed);
    }
}

fn chase<const KIB: usize>(env: &mut Platform, run: BenchRun<'_, '_, '_, '_>) -> FinishedBench {
    let lines = &env.eic7700_l3_lines[..KIB * LINES_PER_KIB];
    link(lines);
    run.measure_batched(env, |_, iters| {
        let mut index = 0;
        mbench_loop!(iters, {
            for _ in 0..lines.len() {
                index = lines[index].0.load(Relaxed) as usize;
            }
        });
        core::hint::black_box(index);
        BatchOutcome::ok(iters * lines.len() as u64)
    })
    .commit()
}
