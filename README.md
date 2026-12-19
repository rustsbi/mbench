# mbench

A black-box functional conformance and micro-benchmark suite for RISC-V M-mode SBI v3.0 firmware (such as OpenSBI and RustSBI).

- **Conformance + micro-benchmarks** across SBI v3.0 extensions, multi-hart SMP scaling, and trap-and-emulate paths.
- **Automated QEMU runner** with per-case watchdog timeouts and crash/hang recovery.
- **Statistical comparison** with median, IQR, relative ratio, and two-sided Mann-Whitney U tests (`table` and `markdown` output).
- **QEMU & real hardware** support: deterministic `-icount` instruction counting in QEMU or standalone bare-metal image booting on silicon.

## Installation

Install the required Rust bare-metal target and `llvm-tools` (`llvm-objcopy`), and make sure `qemu-system-riscv64` is available in `PATH`:

```bash
rustup target add riscv64imac-unknown-none-elf
rustup component add llvm-tools
```

Install the `mbench` CLI from this repository:

```bash
cargo install --path crates/mbench-cli
```

*(Alternatively, invoke it without installing via `cargo run --release -p mbench-cli -- ...`. When `--kernel` is omitted, `mbench run` auto-builds `mbench-target` and expects to be executed from the repository root.)*

## Usage

### Basic run

Pass an M-mode firmware binary to run the full conformance and benchmark suite on QEMU `virt` (4 harts by default):

```bash
mbench run --bios /path/to/opensbi-riscv64-generic-fw_dynamic.bin
```

Results are saved as JSONL to `results/<bios-stem>.jsonl` (override with `--name` or `--out`).

### Comparing firmwares

Use `--name` to give each firmware a short label for both the output filename (`results/<name>.jsonl`) and the comparison table headers, then pass the captures to `mbench compare` (the first file is the baseline):

```bash
mbench run --bios /path/to/opensbi-fw_dynamic.bin --name opensbi
mbench run --bios /path/to/rustsbi-prototyper-dynamic.bin --name rustsbi

mbench compare results/opensbi.jsonl results/rustsbi.jsonl
```

### Deterministic QEMU runs (`--icount`)

Standard QEMU TCG is not cycle-accurate. For reproducible instruction-level comparisons in QEMU, run with single-hart deterministic instruction counting and compare retired instructions (`instret`):

```bash
mbench run --bios /path/to/opensbi-fw_dynamic.bin --name opensbi-icount --smp 1 --icount
mbench run --bios /path/to/rustsbi-prototyper-dynamic.bin --name rustsbi-icount --smp 1 --icount

mbench compare results/opensbi-icount.jsonl results/rustsbi-icount.jsonl --metric instret
```

### Selecting modes, profiles, and subsets

```bash
# Functional conformance checks only
mbench run --bios /path/to/fw_dynamic.bin --mode check

# Benchmarks only, quick profile (5 trials instead of 11), filtered by prefix
mbench run --bios /path/to/fw_dynamic.bin --mode bench --profile quick --filter rfnc/

# Randomized benchmark order with a reproducible seed (helps detect order bias)
mbench run --bios /path/to/fw_dynamic.bin --order shuffle --seed 0x1234

# Include opt-in I/O (DBCN) and destructive (SUSP) benchmarks
mbench run --bios /path/to/fw_dynamic.bin --io --destructive
```

Available profiles: `quick` (5 trials), `normal` (11 trials, default), and `thorough` (21 trials).

### Exporting results

`mbench compare` supports `cycles` (default), `instret`, and `ns` metrics, plain `table` or `markdown` output, and substring filtering:

```bash
mbench compare results/opensbi.jsonl results/rustsbi.jsonl \
  --metric instret \
  --format markdown \
  --filter time/
```

Run `mbench run --help` and `mbench compare --help` for the full list of options.

## Benchmark & Check Suites

Use any prefix below with `--filter`:

| Category | `--filter` prefixes | Coverage |
| --- | --- | --- |
| Conformance | `conformance/` | ABI contracts, error codes, shared-memory security, SMP/HSM behavior |
| Baselines | `baseline/` | Empty loop, counter read, S-mode trap, and I-cache thrash references |
| Core SBI | `base/`, `time/`, `hsm/` | Extension probing, timer programming (`SBI` vs `Sstc`), hart lifecycle |
| SMP & TLB | `spi/`, `rfnc/`, `scale/` | Cross-hart IPIs, `sfence.vma` shootdowns, multi-hart parallel scaling |
| Telemetry & System | `pmu/`, `fwft/`, `sta/`, `nacl/`, `cppc/` | PMU counters, firmware features, steal-time, nested accel, CPPC |
| Events & Channels | `sse/`, `dbtr/`, `mpxy/` | Supervisor software events, debug triggers, message proxy |
| Trap Emulation | `trap/` | Illegal CSR and misaligned load/store trap handling |
| Opt-in (`--io`, `--destructive`) | `dbcn/`, `susp/` | Debug console throughput/read, system suspend |

## Interpreting Results

`mbench compare` prints five sections: platform/firmware summary, SBI v3.0 extension availability matrix, conformance results, benchmark comparison table, and derived cost decomposition (such as M-mode `ecall` overhead and `SBI` vs `Sstc` timer delta).

- **Benchmark cells**: `<median> [<IQR>]`, followed for non-baseline captures by `(<ratio>; <verdict> <p-value>)` using a two-sided Mann-Whitney U test (`alpha = 0.05`).
- **Verdicts**: `faster`, `slower`, `dist-diff` (same median, different distribution), `ns` (no significant difference), `eq` (identical), or `n<5` (too few samples).
- **Markers & statuses**: `!` flags noisy trials; `HW_NAT` means native execution without M-mode trapping was directly verified via SBI PMU firmware counters (unverified misaligned runs emit normal `PASS` results with heuristic notes); `DELEG_S` means it was delegated directly to S-mode; `SKIP(<reason>)` and `FAIL(<reason>)` indicate skipped or failed cases.
- **Timing caveat**: Treat `cycles` and `ns` from non-`-icount` QEMU TCG runs as approximate; use `--smp 1 --icount` with `--metric instret` in QEMU, or run directly on silicon for real cycle latency.

## Running on Hardware

To run `mbench` on a physical RISC-V board (or a custom QEMU command) without `mbench run`:

1. Build the standalone S-mode binary (set `MBENCH_LOAD_ADDR` if your board loads the S-mode payload at a different 4 KiB-aligned address; default is `0x80200000`, and the RISC-V boot header `text_offset` defaults to `MBENCH_LOAD_ADDR - 0x80000000` or can be overridden via `MBENCH_TEXT_OFFSET`):

```bash
MBENCH_LOAD_ADDR=0x80200000 cargo build --release -p mbench-target --target riscv64imac-unknown-none-elf
llvm-objcopy -O binary \
  target/riscv64imac-unknown-none-elf/release/mbench-target \
  target/riscv64imac-unknown-none-elf/release/mbench.bin
```

*(Note: `mbench.bin` embeds the computed `Image` header `text_offset` for `Image`-aware bootloaders such as U-Boot `booti`. On QEMU `virt` with `-bios`, QEMU ignores `Image.text_offset` on raw binaries and loads them at `0x80200000`, so pass the linked ELF `target/riscv64imac-unknown-none-elf/release/mbench-target` to `--kernel` when booting a non-default `MBENCH_LOAD_ADDR`.)*

2. Boot `mbench.bin` as the S-mode payload behind your M-mode firmware. Optional parameters can be passed via `/chosen/bootargs`:

```text
mode=all|check|bench profile=quick|normal|thorough order=fixed|shuffle seed=<u64|0xhex> filter=<substr> io=1 destructive=1 max_harts=<N>
```

3. Capture the serial console log (e.g., `board-opensbi.log`) and pass the raw log directly to `mbench compare` — non-protocol boot lines are ignored automatically:

```bash
mbench compare board-opensbi.log board-rustsbi.log --metric cycles
```

### One RV64 payload for multiple boards

Use the same S-mode `mbench.bin` on RV64IMAC systems with SBI firmware and
a common load address (default `0x80200000`). Pass the hart ID in `a0` and the
board FDT in `a1`. Keep it outside the image including BSS. An ordinary DTB
leaves EIC7700 cache registers untouched and requires no L3 test buffer.

#### EIC7700 SBC A1 cache trials

The optional overlays require an EIC7700 DTB with `/chosen` and `/reserved-memory`
(two address cells and two size cells). Firmware must grant S-mode access to
the cache controller at `0x02010000`. Ensure the scratch region is free writable
DRAM dedicated to mbench or adjust its unit address and reg property together.

| Overlay | Effect |
| --- | --- |
| `eic7700-l3.dtbo` | Reserves 8 MiB at 0x90000000 for dependent-load tests. |
| `eic7700-way-0.dtbo` | Requires WayEnable 0 (one way, 256 KiB). |
| `eic7700-way-f.dtbo` | Enables 16 ways (4 MiB). Use only when nothing needs L3 LIM. |

Omitting `/chosen/rustsbi,eic7700-way-enable` preserves the current setting.
WayEnable can only increase until reset. The payload checks the geometry and
readback before calibration and requests a cold reboot after L3 trials.

Build overlays from source with the following command. Skip this step for the binary package.

```sh
for src in dts/*.dtso; do
    dtc -@ -I dts -O dtb -o "$(basename "$src" .dtso).dtbo" "$src"
done
```

Generate both device trees from the same original SBC A1 DTB.

```sh
for way in 0 f; do
    fdtoverlay -i board.dtb -o "way-$way.dtb" eic7700-l3.dtbo "eic7700-way-$way.dtbo"
    fdtput -t s "way-$way.dtb" /chosen bootargs \
        'mode=bench profile=thorough order=fixed seed=42 max_harts=1 filter=baseline/eic7700/'
done
```

Start each run from a cold reset. Pass the selected DTB to the payload and
preserve its bootargs. Firmware that substitutes its own DTB needs a subsequent
loader that passes the selected tree. Verify serial WayEnable readback before
comparing logs with `mbench compare way0.log wayf.log --metric cycles`.

Each test reports cost per dependent load in a randomized cycle with one link
per 64-byte line. The 2 MiB working set fits only in the larger L3 configuration.
The 128 KiB and 8 MiB cases provide controls below and above both L3 capacities.
