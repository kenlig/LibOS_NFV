# LibOS_NFV

**LibOS_NFV** is a multi-core elastic DPDK SoftNIC dataplane extension built on top of [Junction](https://github.com/JunctionOS/junction) and [Caladan](https://github.com/shenango/caladan) for high-throughput, low-latency multi-tenant UDP NFV workloads.

## Key Architecture & Features

All core dataplane and runtime extensions are self-contained inside `lib/caladan/` (inlined directly in this repository for easy browsing and single-repo reproducibility):

- **Multi-Core Elastic DPDK SoftNIC (`lib/caladan/iokernel/mc.h`, `lib/caladan/iokernel/mc.c`)**:
  - Dedicated per-container RX/TX worker pool with dynamic promotion/demotion (`SHARED <-> DEDICATED`) and elastic worker scaling (`mclcmin` / `mclcmax`) driven by real-time utilization and backpressure telemetry.
  - Lockless `idle_worker_mask` 64-packet direct bypass when no idle sibling worker exists, falling back cleanly to `MC_LOCAL_QUOTA = 32` spill-first `active_buffers[]` work-stealing under skewed elephant flows.
  - Global hardware-RX-rate-aware (`ewma_rx_q8`) `rte_flow` hot-flow placement with share filtering (`15%–68%`), settling cooldown, and active-flow TTL keepalive.
- **Socket-Affine Worker-to-Runtime Dispatch & `SO_REUSEPORT` (`lib/caladan/inc/iokernel/control.h`, `lib/caladan/runtime/net/`)**:
  - Bind-balanced UDP socket affinity slots preventing port-modulo hash collisions across kthreads.
  - Unified IOKernel/Runtime 4-tuple `SO_REUSEPORT` hash (`iok_mc_reuseport_hash()`) with O(1) RCU-protected socket snapshot cache (`udp_rp_cache[]`) and physical-core-first `spread_tbl` placement across multi-L3 topologies.
  - Bounded same-L3 kthread spillover and per-`rxq` slot-budget soft capping (`slot_empty = 0`).
  - Batched UDP socket receive delivery (`udp_conn_recv_batch()`) with multi-waiter wakeup and lock-free overflow drop.

## Repository Layout

- `junction/`: LibOS container runtime, Linux syscall shim, and container launcher (`junction_run`).
- `lib/caladan/`: Inlined Caladan IOKernel & Runtime with the multi-core UDP SoftNIC dataplane (`iokernel/mc.{c,h}`, `runtime/net/{core,transport,udp}.c`, `runtime/{ioqueues,softirq}.c`).
- External third-party dependencies (`dpdk`, `rdma-core`, `spdk`, `pcm`, `snappy`, `glibc`, `flatbuffers`, `cereal`, `FlameGraph`, `jiftools`) are tracked as Git submodules in `.gitmodules`.

## Building

Clone with submodules:
```bash
git clone --recursive https://github.com/kenlig/LibOS_NFV.git
cd LibOS_NFV
```

Install system packages and build dependencies (Ubuntu, GCC 12+, Linux 6.2+):
```bash
scripts/install.sh
```

Build Caladan (`iokerneld` + runtime libraries) and Junction (`junction_run`):
```bash
make -C lib/caladan -j$(nproc) iokerneld libruntime.a libnet.a
scripts/build.sh
```

## Running Multi-Core IOKernel

Example launch with elastic multi-core SoftNIC workers on a DPDK-capable NIC (e.g., ConnectX-5/6):
```bash
sudo ./lib/caladan/iokerneld simple nicpci <NIC_PCI_ADDR> no_hw_qdel stats \
    mcworkers 5 mclcmin 0 mclcmax 4
```

Then run a container application with `junction_run`:
```bash
sudo ./build/junction/junction_run <caladan.config> -- <app_binary> [args...]
```

## Acknowledgements

This project builds upon MIT's [Junction](https://github.com/JunctionOS/junction) (NSDI '24) and [Caladan](https://github.com/shenango/caladan) (OSDI '20). Original licenses are preserved in `LICENSE.md` and `lib/caladan/LICENSE`.
