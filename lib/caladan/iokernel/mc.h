/*
 * mc.h - Multi-core elastic DPDK SoftNIC workers & intra-LC sbb cooperation
 *
 * Design: Route 1a (iokernel/container isolation), pure-UDP fast delivery
 * (non-UDP uses flow_tbl), copy-forward from iokernel-private pktmbuf_pool
 * into each container's private ingress slot region, no deferred_buffer,
 * shared worker W0 running native single-core direct forwarding (no
 * active_buffers[]), dedicated LC worker groups running sbb:
 *   - burst=64, nb_rx<=16 lockless local fast path
 *   - nb_rx>16: spill remaining nb_rx-16 32B descriptors to active_buffers[w]
 *     first, then deliver first 16, then pull up to 16 from head
 *   - streak-based lockless load_state (LIGHT / BUSY / OVERLOADED)
 *   - async hot-flow 5-tuple rte_flow steering via control_thread (with epoch)
 *   - idle scan up to min(4, m-1) clockwise neighbors in members[] from
 *     last_stolen_from, skipping LIGHT; trylock stealing head half (cnt>=2,
 *     or cnt>=1 while DRAINING) with add-before-subtract inflight transfer
 */

#pragma once

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include <base/lock.h>
#include <base/stddef.h>
#include <iokernel/control.h>
#include <iokernel/queue.h>

#include "defs.h"

struct rte_mbuf;
struct rte_mempool;
struct rte_flow;

/* Tuning parameters */
#define MC_RX_BURST_SIZE		64
#define MC_LOCAL_QUOTA			32
#define MC_STEAL_MAX_BATCH		32
#define MC_MAX_SCAN_NEIGHBORS		4
#define MC_ACTIVE_BUF_SIZE		256
#define MC_ACTIVE_BUF_MASK		(MC_ACTIVE_BUF_SIZE - 1)
#define MC_INJECT_RING_SIZE		512
#define MC_INJECT_RING_MASK		(MC_INJECT_RING_SIZE - 1)
#define MC_HOTFLOW_Q_SIZE		64
#define MC_HOTFLOW_Q_MASK		(MC_HOTFLOW_Q_SIZE - 1)
#define MC_MAX_HOT_FLOWS_PER_PROC	16
#define MC_TRACKER_SLOTS		16
#define MC_TRACKER_WINDOW_PKTS		128

#define MC_HIGH_RX_THRESH		17	/* nb_rx > 16 triggers streak */
#define MC_K_BUSY			3
#define MC_K_OVER			8
#define MC_K_COOL			16
#define MC_AB_OVER_THRESH		96
#define MC_AB_LOW_THRESH		8

/* Hot-flow filtering: skip single dominant flow (>68%) so moving it never
 * empties the source worker; allow down to 15% when 4+ hot flows collide. */
#define MC_HF_MIN_SHARE_PCT		15
#define MC_HF_MAX_SHARE_PCT		68
#define MC_HF_PUBLISH_INTV_US		2000ULL
#define MC_HF_SETTLE_US			25000ULL
#define MC_HF_COOLDOWN_US		300000ULL
#define MC_HF_TTL_US			5000000ULL

/* Outer elastic scheduler intervals & hysteresis */
#define MC_EVAL_INTERVAL_US		200ULL
#define MC_THETA_HI_LC			0.55f
#define MC_THETA_SAFE_LC		0.38f
#define MC_THETA_MERGE_SHARED		0.60f
#define MC_SHARED_PROMO_UTIL		0.45f
#define MC_SHARED_PROMO_PKTS		32	/* per eval window (~160 kpps) */
#define MC_PROMO_DIRECT_TWO_PKTS	256	/* near single-core burst -> start with 2 */
#define MC_QDELAY_THRESH_US		20ULL
#define MC_N_PROMO			4
#define MC_N_UP				3
#define MC_N_DOWN			100
#define MC_N_DEMOTE			2500	/* ~500 ms near-zero traffic */
#define MC_COOL_UP_US			2000ULL
#define MC_COOL_DOWN_US			500000ULL
#define MC_T_QUIET_US			100ULL
#define MC_T_DRAIN_MAX_US		5000ULL

#define MC_OWNER_NONE			UINT16_MAX
#define MC_SHARED_HASH_SIZE		8192
#define MC_SHARED_HASH_MASK		(MC_SHARED_HASH_SIZE - 1)

/* NIC rte_flow priorities (group 0) */
#define MC_FLOW_PRIO_HOT		0
#define MC_FLOW_PRIO_PROC_A		1
#define MC_FLOW_PRIO_PROC_B		2

/* Worker lifecycle states (written ONLY by sched_poll() core) */
enum mc_worker_state {
	MC_W_PARKED = 0,
	MC_W_STARTING,
	MC_W_ACTIVE_SHARED,
	MC_W_ACTIVE_DEDICATED,
	MC_W_DRAINING,
};

/* Container network mode (written ONLY by sched_poll() core) */
enum mc_io_mode {
	MC_MODE_SHARED = 0,
	MC_MODE_PROMOTING,
	MC_MODE_DEDICATED,
	MC_MODE_DEMOTING,
};

/* Per-worker data-plane load indicator (written locklessly by worker) */
enum mc_load_state {
	MC_LOAD_LIGHT = 0,
	MC_LOAD_BUSY,
	MC_LOAD_OVERLOADED,
};

/* Hot-flow publication handshake */
enum mc_hf_state {
	MC_HF_EMPTY = 0,
	MC_HF_READY,
	MC_HF_CLAIMED,
};

struct mc_flow_key {
	uint32_t	src_ip;
	uint32_t	dst_ip;
	uint16_t	src_port;
	uint16_t	dst_port;
};

/* Strictly 32-byte aligned task descriptor (2 per 64B cache line) */
struct mc_task_desc {
	struct rte_mbuf	*mbuf;		/* 0..7 */
	uint32_t	rss_hash;	/* 8..11 */
	uint32_t	src_ip;		/* 12..15 */
	uint32_t	dst_ip;		/* 16..19 */
	uint16_t	src_port;	/* 20..21 */
	uint16_t	dst_port;	/* 22..23 */
	uint16_t	pkt_len;	/* 24..25 */
	uint8_t		proto;		/* 26 */
	uint8_t		csum_type;	/* 27 */
	uint8_t		is_udp;		/* 28 */
	uint8_t		pad[3];		/* 29..31 */
} __aligned(32);

BUILD_ASSERT(sizeof(struct mc_task_desc) == 32);

/* Per-(LC proc, worker) stealable descriptor ring (iokernel-internal only) */
struct mc_active_buffer {
	spinlock_t		lock __aligned(CACHE_LINE_SIZE);
	uint32_t		head __aligned(CACHE_LINE_SIZE);
	uint32_t		tail;
	uint32_t		count;
	struct mc_task_desc	slots[MC_ACTIVE_BUF_SIZE] __aligned(CACHE_LINE_SIZE);
} __aligned(CACHE_LINE_SIZE);

/* Per-(proc, worker) private ingress copy-forward slot allocator */
struct mc_slot_pool {
	char		*base_ptr;
	shmptr_t	base_shm;
	uint32_t	free_top;
	uint32_t	in_use_cnt;
	uint16_t	free_stack[IOK_MC_RX_SLOTS_PER_WORKER];
	uint8_t		in_use[IOK_MC_RX_SLOTS_PER_WORKER];
} __aligned(CACHE_LINE_SIZE);

struct mc_active_snap {
	uint16_t	active_count;
	uint16_t	active_ids[NCPU];
	uint16_t	flow_tbl[NCPU];
	uint8_t		active_map[NCPU];
	/* Physical-core-first kthread ordering for UDP socket affinity */
	uint16_t	spread_tbl[NCPU];
	uint16_t	spread_rank[NCPU];
	/* Flat packed same-L3 active peer groups (built in mc_update_proc_cores) */
	uint16_t	l3_grp_off[NCPU];
	uint16_t	l3_grp_cnt[NCPU];
	uint16_t	l3_members[NCPU];
};

struct mc_member_snap {
	uint16_t	nr_members;
	uint16_t	members[IOK_MC_MAX_WORKERS];
	uint64_t	active_mask;
};

struct mc_txq_owner {
	uint16_t	cur;
	uint16_t	want;
};

/* Control-thread-only tracking for installed per-flow rte_flow rules */
struct mc_hot_flow_entry {
	bool			active;
	struct mc_flow_key	key;
	uint16_t		dst_rxq;
	struct rte_flow		*flow;
	uint64_t		last_move_tsc;
	uint64_t		last_seen_tsc;
};

struct mc_proc_reconf_stats {
	uint64_t	promotions;
	uint64_t	demotions;
	uint64_t	scale_ups;
	uint64_t	scale_downs;
	uint64_t	drain_aborts;
};

/* Per-container multi-core networking state (allocated in iokernel only) */
struct mc_proc {
	struct proc		*p;
	uint16_t		w_slots;	/* == mc_max_workers */
	bool			is_lc;
	enum mc_io_mode		io_mode;

	uint32_t		reconf_epoch;
	uint64_t		rss_mask;
	uint64_t		poll_mask;
	uint16_t		w_min;
	uint16_t		w_max;

	/* Double-buffered active kthread snapshot (writer: sched_poll) */
	struct mc_active_snap	core_snap[2];
	uint32_t		core_snap_idx;

	/* Double-buffered compact dedicated member list (writer: sched_poll) */
	struct mc_member_snap	member_snap[2];
	uint32_t		member_snap_idx;

	/* Two-step lockless TX queue ownership per kthread */
	struct mc_txq_owner	tx_owner[NCPU];

	/* Lockless wakeup hint set by workers when active_count == 0 */
	uint8_t			need_wake;

	/* Lockless bitmask of dedicated workers currently LIGHT/idle (state-change-only writes) */
	uint64_t		idle_worker_mask __aligned(CACHE_LINE_SIZE);

	/* Shared worker W0 per-proc counters (single writer: W0) */
	uint64_t		shared_pkts;
	uint64_t		last_shared_pkts;

	/* Elastic scheduling hysteresis (sched_poll only) */
	uint32_t		promo_streak;
	uint32_t		overload_streak;
	uint32_t		underload_streak;
	uint32_t		idle_streak;
	uint64_t		last_scale_tsc;
	float			ewma_util;
	uint64_t		last_rxq_full_sum;
	uint64_t		last_cpu_sum;
	uint64_t		last_tx_bp_sum;
	uint64_t		last_tx_calls_sum;
	uint64_t		last_ded_pkts_sum;

	/* Pending async control-plane reconfiguration */
	bool			reconf_inflight;
	bool			clear_shared_bit_pending;
	uint64_t		pending_req_id;
	uint64_t		pending_mask;
	uint16_t		pending_worker;
	int			pending_op;
	uint16_t		flow_prio;

	/* Two-phase async detach */
	bool			detaching;
	bool			demote_sent;
	bool			demote_done;
	uint64_t		detach_w0_gen;

	/* Control-thread-only hot-flow table (no data-plane locking) */
	struct mc_hot_flow_entry hot_flows[MC_MAX_HOT_FLOWS_PER_PROC];
	uint16_t		nr_hot_flows_per_w[IOK_MC_MAX_WORKERS];
	uint64_t		last_hf_reconf_tsc;
	uint64_t		last_hf_wake_tsc;

	struct mc_proc_reconf_stats stats;

	/* Allocated only for LC containers (iokernel-internal only) */
	struct mc_active_buffer	*active_buffers;

	/* One private ingress slot pool per worker [0 .. w_slots - 1] */
	struct mc_slot_pool	rx_slots[];
};

struct mc_hot_flow_pub {
	int			state __aligned(CACHE_LINE_SIZE);
	struct mc_flow_key	key;
	uint64_t		last_pub_tsc;
};

struct mc_tracker_entry {
	struct mc_flow_key	key;
	uint32_t		count;
};

struct mc_flow_tracker {
	uint32_t		total;
	struct mc_tracker_entry	entries[MC_TRACKER_SLOTS];
};

struct mc_hotflow_req {
	uint32_t		epoch;
	uint16_t		src_w;
	uint16_t		dst_w;
	struct proc		*p;
	struct mc_flow_key	key;
};

struct mc_tx_compl_item {
	struct proc	*p;
	struct thread	*th;
	unsigned long	completion_data;
};

struct mc_inject_ring {
	spinlock_t	lock;
	uint32_t	head;
	uint32_t	tail;
	uint32_t	count;
	struct rte_mbuf	*bufs[MC_INJECT_RING_SIZE];
} __aligned(CACHE_LINE_SIZE);

/* Monotonic single-writer telemetry counters */
struct mc_worker_stats {
	uint64_t	loops;
	uint64_t	busy_cycles;
	uint64_t	total_cycles;
	uint64_t	rx_pkts;
	uint64_t	rx_calls;
	uint64_t	rx_full_bursts;
	uint64_t	tx_pkts;
	uint64_t	tx_calls;
	uint64_t	tx_backpressure;
	uint64_t	e_cpu;
	uint64_t	e_rxq_full;
	uint64_t	e_slot_empty;
	uint64_t	e_drop;
	uint64_t	steal_ok;
	uint64_t	steal_pkts;
	uint64_t	kth_sock_hit;
	uint64_t	kth_l3_spill;
	uint64_t	hotflow_reqs;
} __aligned(CACHE_LINE_SIZE);

struct mc_worker {
	uint16_t		id;
	int			state;		/* enum mc_worker_state (writer: sched_poll) */
	unsigned int		core;		/* NCPU when PARKED */
	bool			target_is_dedicated;
	bool			ready_ack;
	bool			parked_ack;
	bool			reconf_cut_done;
	bool			tx_stop;
	bool			tx_drained;
	bool			rx_quiet;
	bool			force_drop;
	bool			force_done;
	uint64_t		quiet_since_tsc;
	uint64_t		drain_start_tsc;
	struct proc		*owner_proc;

	pthread_t		pthread;
	pid_t			tid;
	pthread_mutex_t		park_mu;
	pthread_cond_t		park_cv;
	bool			wake_flag;
	bool			stop_flag;

	/* Quiescent loop counter (writer: worker) */
	uint64_t		loop_gen __aligned(CACHE_LINE_SIZE);

	/* sbb collaboration state */
	int			load_state __aligned(CACHE_LINE_SIZE);
	uint32_t		high_rx_streak;
	uint32_t		low_rx_streak;
	uint16_t		last_stolen_from;
	uint16_t		udp_rr;
	uint16_t		tx_rr;
	struct mc_hot_flow_pub	hot_flow;
	struct mc_flow_tracker	tracker;

	/* Ownership counters */
	int64_t			inflight_mbufs __aligned(CACHE_LINE_SIZE);
	int64_t			inflight_tx;

	/* Per-worker private TX completion mempool & overflow ring */
	struct rte_mempool	*tx_mbuf_pool;
	struct rte_mbuf		*pending_tx[IOKERNEL_TX_BURST_SIZE];
	uint16_t		n_pending_tx;
	bool			tx_cleanup_unsupported;
	struct mc_tx_compl_item	*compl_ovf;
	uint32_t		compl_head;
	uint32_t		compl_tail;
	uint32_t		compl_mask;

	/* Loopback / ARP cross-worker injection ring */
	struct mc_inject_ring	inject_q;

	/* Per-worker SPSC hot-flow steer request queue to control_thread */
	struct {
		uint32_t		head;
		uint32_t		tail;
		struct mc_hotflow_req	items[MC_HOTFLOW_Q_SIZE];
	} hotflow_q __aligned(CACHE_LINE_SIZE);

	/* Telemetry snapshot & deltas (prev_* owned exclusively by sched_poll) */
	struct mc_worker_stats	st;
	struct mc_worker_stats	prev_st;
	float			ewma_util;
	uint32_t		ewma_rx_q8;	/* EWMA of own HW RX pkts per eval window << 8 */
} __aligned(CACHE_LINE_SIZE);

enum mc_reconf_op {
	MC_RECONF_SET_SHARED_RSS = 1,
	MC_RECONF_PROMOTE_PROC,
	MC_RECONF_UPDATE_PROC_RSS,
	MC_RECONF_DEMOTE_PROC,
	MC_RECONF_RESTORE_PROC_RSS,
};

struct mc_reconf_req {
	uint64_t	req_id;
	enum mc_reconf_op op;
	struct proc	*p;
	uint64_t	mask;
	uint16_t	drop_queue;	/* UINT16_MAX if none */
	uint16_t	worker_id;
	uint32_t	epoch;
	int		status;
};

/* Global multi-core state exposed to other iokernel modules */
extern uint16_t mc_max_workers;
extern bool mc_has_subset_rss;
extern bool mc_has_hotflow_steer;
extern struct mc_worker mc_workers[IOK_MC_MAX_WORKERS];

/* Init & shutdown */
extern void mc_select_worker_count(uint16_t max_rx_q, uint16_t max_tx_q, bool is_tap);
extern int mc_flow_probe_and_init_reta(uint16_t reta_size, uint64_t rss_offloads);
extern int mc_init(void);

/* Container lifecycle (control_thread side) */
extern int mc_proc_init(struct proc *p);
extern void mc_proc_destroy(struct proc *p);

/* Container lifecycle (sched_dp_core side) */
extern void mc_client_attach(struct proc *p);
extern void mc_client_begin_detach(struct proc *p);
extern void mc_update_proc_cores(struct proc *p);

/* Control-thread async handlers (called ONLY on control_thread) */
extern void mc_control_handle_reconf(struct mc_reconf_req *req);
extern void mc_control_drain_hotflows(void);
extern void mc_control_age_hotflows(void);

/* Scheduler-core callbacks (called ONLY on sched_dp_core) */
extern void mc_handle_reconf_done(struct mc_reconf_req *req);
extern void mc_sched_poll(void);

/* Per-worker TX completion callback (invoked from mempool_completion.c) */
extern bool mc_tx_send_completion(void *obj);

/* Diagnostics (called from stat.c print_stats_thread) */
extern void mc_print_stats(void);

/* Helper provided by tx.c */
extern struct rte_mempool *tx_create_completion_pool_named(const char *name);
extern void mc_tx_prepare_mbuf(struct rte_mbuf *buf, struct thread *th,
			       union txpkt_xmit_cmd cmd, unsigned long compl,
			       char *buffer, uint16_t hash, uint16_t worker_id);

static inline uint64_t mc_proc_poll_mask(struct proc *p)
{
	if (unlikely(!p || !p->mc))
		return 1ULL;
	return __atomic_load_n(&p->mc->poll_mask, __ATOMIC_ACQUIRE);
}
