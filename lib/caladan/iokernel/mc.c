/*
 * mc.c - Multi-core elastic DPDK SoftNIC workers & intra-LC sbb cooperation
 */

#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <rte_arp.h>
#include <rte_byteorder.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_flow.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_mempool.h>
#include <rte_udp.h>

#include <base/atomic.h>
#include <base/lock.h>
#include <base/log.h>
#include <base/lrpc.h>
#include <base/stddef.h>
#include <base/time.h>
#include <iokernel/control.h>
#include <iokernel/queue.h>
#include <iokernel/shm.h>

#include "defs.h"
#include "mc.h"
#include "sched.h"

#define MC_COMPL_OVF_SIZE	65536U
#define MC_COMPL_OVF_MASK	(MC_COMPL_OVF_SIZE - 1U)
#define MC_MAX_PAYLOAD_LEN	(IOK_MC_RX_SLOT_SIZE - IOK_MC_RX_DATA_OFFSET)
#define MC_WORKER_SLOT_BYTES	((size_t)IOK_MC_RX_SLOTS_PER_WORKER * IOK_MC_RX_SLOT_SIZE)

/* Global state exported via mc.h */
uint16_t mc_max_workers = 1;
bool mc_has_subset_rss;
bool mc_has_hotflow_steer;
/* Per-CPU L3 cache domain ID (loaded once at mc_init from sysfs) */
static uint16_t mc_cpu_l3[NCPU];

static void mc_init_l3_topology(void)
{
	for (unsigned int c = 0; c < NCPU; c++) {
		char path[128];
		FILE *f;
		unsigned int id = 0;
		snprintf(path, sizeof(path),
			 "/sys/devices/system/cpu/cpu%u/cache/index3/id", c);
		f = fopen(path, "r");
		if (f && fscanf(f, "%u", &id) == 1) {
			mc_cpu_l3[c] = (uint16_t)id;
			fclose(f);
			continue;
		}
		if (f)
			fclose(f);
		snprintf(path, sizeof(path),
			 "/sys/devices/system/cpu/cpu%u/topology/physical_package_id", c);
		f = fopen(path, "r");
		if (f && fscanf(f, "%u", &id) == 1)
			mc_cpu_l3[c] = (uint16_t)id;
		else
			mc_cpu_l3[c] = 0;
		if (f)
			fclose(f);
	}
}

struct mc_worker mc_workers[IOK_MC_MAX_WORKERS];

/* DPDK RSS capabilities probed during dpdk_late_init() */
static uint16_t mc_reta_size;
static uint64_t mc_rss_hf;
static bool mc_rss_use_key;

/* Double-buffered wait-free open-addressing IPv4 lookup tables */
struct mc_ip_slot {
	uint32_t	ip;
	struct proc	*p;
};

struct mc_ip_table {
	struct mc_ip_slot	slots[MC_SHARED_HASH_SIZE];
};

static struct mc_ip_table mc_shared_tabs[2];
static uint32_t mc_shared_tab_idx;

static struct mc_ip_table mc_all_tabs[2];
static uint32_t mc_all_tab_idx;

/* Double-buffered snapshot of all non-detaching attached procs (for W0 TX sweep) */
struct mc_proc_list_snap {
	uint16_t	nr;
	struct proc	*procs[IOKERNEL_MAX_PROC];
};

static struct mc_proc_list_snap mc_all_lists[2];
static uint32_t mc_all_list_idx;

/* sched_dp_core-owned list of all attached procs (including detaching ones) */
static struct proc *mc_procs[IOKERNEL_MAX_PROC];
static uint16_t mc_nr_procs;
static uint64_t mc_next_req_id = 1;
static uint64_t mc_last_eval_tsc;
static uint64_t mc_detach_gen[IOKERNEL_MAX_PROC][IOK_MC_MAX_WORKERS];
static uint64_t mc_promo_w0_gen[IOKERNEL_MAX_PROC];
static uint8_t mc_dp_error[IOKERNEL_MAX_PROC];

/* control_thread-owned list of initialized SoftNIC procs (for TTL aging) */
static struct proc *mc_ctl_procs[IOKERNEL_MAX_PROC];
static uint16_t mc_ctl_nr_procs;

/* Global control-plane counters (read opportunistically by print_stats) */
static uint64_t mc_stat_hf_installed;
static uint64_t mc_stat_hf_moved;
static uint64_t mc_stat_hf_aged;
static uint64_t mc_stat_hf_rejected;
static uint64_t mc_stat_reconf_ok;
static uint64_t mc_stat_reconf_fail;

static inline bool mc_can_steer(void)
{
	if (mc_max_workers <= 1)
		return false;
	return mc_has_subset_rss ||
	       (cfg.allow_loopback && dataplane_mode == IOK_NET_MODE_DPDK_TAP);
}

static inline uint32_t mc_hash_ip(uint32_t ip)
{
	ip ^= ip >> 16;
	ip *= 0x7feb352dU;
	ip ^= ip >> 15;
	ip *= 0x846ca68bU;
	ip ^= ip >> 16;
	return ip & MC_SHARED_HASH_MASK;
}

static void mc_ip_table_clear(struct mc_ip_table *t)
{
	memset(t->slots, 0, sizeof(t->slots));
}

static void mc_ip_table_insert(struct mc_ip_table *t, uint32_t ip, struct proc *p)
{
	uint32_t idx;

	if (unlikely(ip == 0 || !p))
		return;
	idx = mc_hash_ip(ip);
	for (uint32_t step = 0; step < MC_SHARED_HASH_SIZE; step++) {
		struct mc_ip_slot *s = &t->slots[(idx + step) & MC_SHARED_HASH_MASK];
		if (s->ip == 0 || s->ip == ip) {
			s->ip = ip;
			s->p = p;
			return;
		}
	}
	log_warn("mc: IP lookup table full, failed to insert %u.%u.%u.%u",
		 (ip >> 24) & 0xff, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
}

static inline struct proc *mc_ip_table_lookup(const struct mc_ip_table *t, uint32_t ip)
{
	uint32_t idx;

	if (unlikely(ip == 0))
		return NULL;
	idx = mc_hash_ip(ip);
	for (uint32_t step = 0; step < MC_SHARED_HASH_SIZE; step++) {
		const struct mc_ip_slot *s = &t->slots[(idx + step) & MC_SHARED_HASH_MASK];
		if (s->ip == ip)
			return s->p;
		if (s->ip == 0)
			return NULL;
	}
	return NULL;
}

static inline struct proc *mc_lookup_shared(uint32_t ip)
{
	uint32_t idx = __atomic_load_n(&mc_shared_tab_idx, __ATOMIC_ACQUIRE) & 1U;
	return mc_ip_table_lookup(&mc_shared_tabs[idx], ip);
}

static inline struct proc *mc_lookup_all(uint32_t ip)
{
	uint32_t idx = __atomic_load_n(&mc_all_tab_idx, __ATOMIC_ACQUIRE) & 1U;
	return mc_ip_table_lookup(&mc_all_tabs[idx], ip);
}

static void mc_rebuild_shared_tab(void)
{
	uint32_t next = (mc_shared_tab_idx + 1U) & 1U;
	struct mc_ip_table *t = &mc_shared_tabs[next];

	mc_ip_table_clear(t);
	for (uint16_t i = 0; i < mc_nr_procs; i++) {
		struct proc *p = mc_procs[i];
		struct mc_proc *mp = p->mc;
		if (!mp || mp->detaching || p->kill)
			continue;
		if (mp->io_mode == MC_MODE_DEDICATED)
			continue;
		mc_ip_table_insert(t, p->ip_addr, p);
	}
	__atomic_store_n(&mc_shared_tab_idx, next, __ATOMIC_RELEASE);
}

static void mc_rebuild_all_tabs(void)
{
	uint32_t next_t = (mc_all_tab_idx + 1U) & 1U;
	uint32_t next_l = (mc_all_list_idx + 1U) & 1U;
	struct mc_ip_table *t = &mc_all_tabs[next_t];
	struct mc_proc_list_snap *l = &mc_all_lists[next_l];
	uint16_t cnt = 0;

	mc_ip_table_clear(t);
	for (uint16_t i = 0; i < mc_nr_procs; i++) {
		struct proc *p = mc_procs[i];
		struct mc_proc *mp = p->mc;
		if (!mp || mp->detaching || p->kill)
			continue;
		mc_ip_table_insert(t, p->ip_addr, p);
		l->procs[cnt++] = p;
	}
	l->nr = cnt;
	__atomic_store_n(&mc_all_tab_idx, next_t, __ATOMIC_RELEASE);
	__atomic_store_n(&mc_all_list_idx, next_l, __ATOMIC_RELEASE);
}

static void mc_publish_poll_mask(struct proc *p, uint64_t mask)
{
	struct mc_proc *mp = p->mc;

	__atomic_store_n(&mp->poll_mask, mask, __ATOMIC_RELEASE);
	if (likely(p->runtime_info))
		__atomic_store_n(&p->runtime_info->rx_poll_worker_mask, mask, __ATOMIC_RELEASE);
}

static void mc_rebuild_member_snap(struct proc *p)
{
	struct mc_proc *mp = p->mc;
	uint32_t next = (mp->member_snap_idx + 1U) & 1U;
	struct mc_member_snap *s = &mp->member_snap[next];
	uint16_t nr = 0;
	uint64_t amask = 0;

	for (uint16_t w = 1; w < mc_max_workers; w++) {
		struct mc_worker *wk = &mc_workers[w];
		if (wk->owner_proc == p &&
		    (wk->state == MC_W_ACTIVE_DEDICATED || wk->state == MC_W_DRAINING)) {
			s->members[nr++] = w;
			if (wk->state == MC_W_ACTIVE_DEDICATED)
				amask |= (1ULL << w);
		}
	}
	s->nr_members = nr;
	s->active_mask = amask;
	__atomic_store_n(&mp->member_snap_idx, next, __ATOMIC_RELEASE);
}

static void mc_assign_tx_owners(struct proc *p, uint64_t mask)
{
	struct mc_proc *mp = p->mc;
	uint16_t qs[IOK_MC_MAX_WORKERS];
	uint16_t nq = 0;

	for (uint16_t w = 0; w < mc_max_workers; w++) {
		if (mask & (1ULL << w))
			qs[nq++] = w;
	}
	for (uint16_t k = 0; k < p->thread_count; k++) {
		uint16_t want = nq ? qs[k % nq] : MC_OWNER_NONE;
		__atomic_store_n(&mp->tx_owner[k].want, want, __ATOMIC_RELEASE);
	}
}

static inline uint32_t mc_rxq_depth(const struct thread *th, uint16_t w)
{
	uint32_t head = ACCESS_ONCE(th->rxq[w].send_head);
	uint32_t tail = __atomic_load_n(th->rxq[w].recv_head_wb, __ATOMIC_ACQUIRE);
	return head - tail;
}

static bool mc_all_rxq_empty(const struct proc *p, uint16_t w)
{
	for (uint16_t k = 0; k < p->thread_count; k++) {
		if (mc_rxq_depth(&p->threads[k], w) != 0)
			return false;
	}
	return true;
}

static uint16_t mc_mask_to_queues(uint64_t mask, uint16_t *queues)
{
	uint16_t n = 0;

	for (uint16_t w = 0; w < mc_max_workers; w++) {
		if (mask & (1ULL << w))
			queues[n++] = w;
	}
	return n;
}

static uint16_t mc_pick_queue_from_mask(uint64_t mask, uint32_t hash)
{
	uint16_t qs[IOK_MC_MAX_WORKERS];
	uint16_t n = mc_mask_to_queues(mask, qs);

	if (unlikely(n == 0))
		return 0;
	return qs[hash % n];
}

static bool mc_inject_push(struct mc_inject_ring *r, struct rte_mbuf *m)
{
	bool ok = false;

	spin_lock(&r->lock);
	if (likely(r->count < MC_INJECT_RING_SIZE)) {
		r->bufs[r->tail & MC_INJECT_RING_MASK] = m;
		r->tail++;
		r->count++;
		ok = true;
	}
	spin_unlock(&r->lock);
	return ok;
}

static uint16_t mc_inject_pop_bulk(struct mc_inject_ring *r, struct rte_mbuf **out,
				   uint16_t max_n)
{
	uint16_t n = 0;

	if (likely(__atomic_load_n(&r->count, __ATOMIC_RELAXED) == 0))
		return 0;
	spin_lock(&r->lock);
	while (n < max_n && r->count > 0) {
		out[n++] = r->bufs[r->head & MC_INJECT_RING_MASK];
		r->head++;
		r->count--;
	}
	spin_unlock(&r->lock);
	return n;
}

static void mc_inject_flush_free(struct mc_inject_ring *r)
{
	struct rte_mbuf *bufs[64];
	uint16_t n;

	while ((n = mc_inject_pop_bulk(r, bufs, 64)) > 0)
		rte_pktmbuf_free_bulk(bufs, n);
}

/* ---------------- Per-(proc, worker) ingress slot allocator ---------------- */

static inline bool mc_slot_alloc(struct mc_slot_pool *sp, char **ptr_out,
				 shmptr_t *shm_out, uint16_t *idx_out)
{
	uint16_t idx;

	if (unlikely(sp->free_top == 0))
		return false;
	idx = sp->free_stack[--sp->free_top];
	sp->in_use[idx] = 1;
	sp->in_use_cnt++;
	*idx_out = idx;
	*ptr_out = sp->base_ptr + (size_t)idx * IOK_MC_RX_SLOT_SIZE;
	*shm_out = sp->base_shm + (shmptr_t)idx * IOK_MC_RX_SLOT_SIZE;
	return true;
}

static inline void mc_slot_undo_alloc(struct mc_slot_pool *sp, uint16_t idx)
{
	sp->in_use[idx] = 0;
	sp->in_use_cnt--;
	sp->free_stack[sp->free_top++] = idx;
}

static bool mc_drain_txcmdq_proc(struct mc_worker *w, struct proc *p, struct mc_proc *mp)
{
	struct mc_slot_pool *sp = &mp->rx_slots[w->id];
	uint32_t drained = 0;
	uint16_t wid = w->id;

	for (uint16_t k = 0; k < p->thread_count; k++) {
		struct lrpc_chan_in *ch = &p->threads[k].txcmdq[wid];
		union txcmdq_cmd cmd;
		unsigned long payload;
		int budget = 256;

		while (budget-- > 0 && lrpc_recv(ch, &cmd.lrpc_cmd, &payload)) {
			if (unlikely(cmd.txcmd != TXCMD_NET_COMPLETE)) {
				log_warn_ratelimited("mc: w%u bad txcmd %u from pid %d",
						     wid, cmd.txcmd, p->pid);
				continue;
			}
			if (unlikely(payload < sp->base_shm)) {
				log_warn_ratelimited("mc: w%u underflow rx slot shmptr %lx",
						     wid, payload);
				continue;
			}
			size_t rel = payload - sp->base_shm;
			if (unlikely(rel >= MC_WORKER_SLOT_BYTES ||
				     (rel & (IOK_MC_RX_SLOT_SIZE - 1U)) != 0)) {
				log_warn_ratelimited("mc: w%u invalid rx slot shmptr %lx",
						     wid, payload);
				continue;
			}
			uint16_t idx = (uint16_t)(rel / IOK_MC_RX_SLOT_SIZE);
			if (unlikely(!sp->in_use[idx] ||
				     sp->free_top >= IOK_MC_RX_SLOTS_PER_WORKER)) {
				log_warn_ratelimited("mc: w%u duplicate rx slot release %u",
						     wid, idx);
				continue;
			}
			sp->in_use[idx] = 0;
			sp->in_use_cnt--;
			sp->free_stack[sp->free_top++] = idx;
			drained++;
		}
	}

	return drained > 0;
}

/* ---------------- Packet parsing & Misra-Gries tracker ---------------- */

static inline bool mc_flow_eq(const struct mc_flow_key *a, const struct mc_flow_key *b)
{
	return a->src_ip == b->src_ip && a->dst_ip == b->dst_ip &&
	       a->src_port == b->src_port && a->dst_port == b->dst_port;
}

static inline void mc_tracker_add(struct mc_flow_tracker *tr, const struct mc_task_desc *d)
{
	struct mc_flow_key k = {
		.src_ip = d->src_ip,
		.dst_ip = d->dst_ip,
		.src_port = d->src_port,
		.dst_port = d->dst_port,
	};
	int empty_idx = -1;

	tr->total++;
	for (int i = 0; i < MC_TRACKER_SLOTS; i++) {
		if (tr->entries[i].count > 0 && mc_flow_eq(&tr->entries[i].key, &k)) {
			tr->entries[i].count++;
			return;
		}
		if (tr->entries[i].count == 0 && empty_idx < 0)
			empty_idx = i;
	}
	if (empty_idx >= 0) {
		tr->entries[empty_idx].key = k;
		tr->entries[empty_idx].count = 1;
		return;
	}
	for (int i = 0; i < MC_TRACKER_SLOTS; i++) {
		if (tr->entries[i].count > 0)
			tr->entries[i].count--;
	}
}

static inline bool mc_parse_mbuf(struct rte_mbuf *buf, struct mc_task_desc *d,
				 bool *is_arp_out)
{
	uint32_t pkt_len = rte_pktmbuf_pkt_len(buf);
	const struct rte_ether_hdr *eth;
	uint16_t etype;

	*is_arp_out = false;
	if (unlikely(pkt_len < sizeof(*eth) || pkt_len > UINT16_MAX))
		return false;

	eth = rte_pktmbuf_mtod(buf, const struct rte_ether_hdr *);
	etype = rte_be_to_cpu_16(eth->ether_type);

	d->mbuf = buf;
	d->rss_hash = (buf->ol_flags & RTE_MBUF_F_RX_RSS_HASH) ? buf->hash.rss : 0;
	d->src_ip = 0;
	d->dst_ip = 0;
	d->src_port = 0;
	d->dst_port = 0;
	d->pkt_len = (uint16_t)pkt_len;
	d->proto = 0;
	d->is_udp = 0;
	d->pad[0] = d->pad[1] = d->pad[2] = 0;

	if ((buf->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_GOOD)
		d->csum_type = CHECKSUM_TYPE_UNNECESSARY;
	else
		d->csum_type = CHECKSUM_TYPE_NEEDED;

	if (likely(etype == RTE_ETHER_TYPE_IPV4)) {
		if (unlikely(pkt_len < sizeof(*eth) + sizeof(struct rte_ipv4_hdr)))
			return false;
		const struct rte_ipv4_hdr *ip = (const struct rte_ipv4_hdr *)(eth + 1);
		uint16_t ihl = (uint16_t)(ip->version_ihl & 0x0fU) * 4U;
		if (unlikely(ihl < sizeof(*ip) || pkt_len < sizeof(*eth) + ihl))
			return false;
		d->src_ip = rte_be_to_cpu_32(ip->src_addr);
		d->dst_ip = rte_be_to_cpu_32(ip->dst_addr);
		d->proto = ip->next_proto_id;
		if (likely(d->proto == IPPROTO_UDP) &&
		    likely((rte_be_to_cpu_16(ip->fragment_offset) & 0x3fffU) == 0) &&
		    likely(pkt_len >= sizeof(*eth) + ihl + sizeof(struct rte_udp_hdr))) {
			const struct rte_udp_hdr *uh =
				(const struct rte_udp_hdr *)((const uint8_t *)ip + ihl);
			d->src_port = rte_be_to_cpu_16(uh->src_port);
			d->dst_port = rte_be_to_cpu_16(uh->dst_port);
			d->is_udp = 1;
			if (unlikely(d->rss_hash == 0)) {
				uint32_t h = d->src_ip ^ (d->dst_ip * 2654435761U) ^
					     ((uint32_t)d->src_port << 16) ^ d->dst_port;
				d->rss_hash = h;
			}
		}
		return true;
	}

	if (etype == RTE_ETHER_TYPE_ARP) {
		if (unlikely(pkt_len < sizeof(*eth) + sizeof(struct rte_arp_hdr)))
			return false;
		const struct rte_arp_hdr *arp = (const struct rte_arp_hdr *)(eth + 1);
		d->dst_ip = rte_be_to_cpu_32(arp->arp_data.arp_tip);
		*is_arp_out = true;
		return true;
	}

	return false;
}

static inline void mc_notify_thread(struct proc *p, struct mc_proc *mp, struct thread *th)
{
	__atomic_store_n(&th->rx_notify, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&mp->need_wake, 1, __ATOMIC_RELEASE);
	(void)p;
}

#define MC_RXQ_SPILL_THRESH	1024U
#define MC_RXQ_PEER_CAP		1024U

static inline uint32_t mc_rxq_depth_fresh(struct lrpc_chan_out *chan, uint32_t thresh)
{
	uint32_t depth = lrpc_get_cached_length(chan);
	if (unlikely(depth >= thresh)) {
		lrpc_poll_send_tail(chan);
		depth = lrpc_get_cached_length(chan);
	}
	return depth;
}

static inline uint16_t mc_udp_home_kt(const struct proc *p,
				      const struct mc_active_snap *snap,
				      uint16_t tc, const struct mc_task_desc *d,
				      bool *sock_hit_out)
{
	*sock_hit_out = false;
	if (likely(p->runtime_info && d->dst_port != 0)) {
		uint32_t hval = __atomic_load_n(
			&p->runtime_info->udp_port_hints[d->dst_port & IOK_MC_UDP_HINT_MASK],
			__ATOMIC_ACQUIRE);
		if (likely(IOK_MC_UDP_HINT_PORT(hval) == d->dst_port)) {
			uint8_t nr = IOK_MC_UDP_HINT_NR(hval);
			if (likely(nr == 1U)) {
				*sock_hit_out = true;
				uint8_t slot = IOK_MC_UDP_HINT_KT(hval);
				if (likely(slot < tc))
					return snap->spread_tbl[slot];
				uint16_t idx = (slot != IOK_MC_UDP_HINT_NO_KT)
					       ? (uint16_t)(slot % tc)
					       : (uint16_t)(d->dst_port % tc);
				return snap->spread_tbl[idx];
			}
			if (nr > 1U) {
				*sock_hit_out = true;
				uint32_t rph = iok_mc_reuseport_hash(d->src_ip, d->src_port,
								     d->dst_ip, d->dst_port);
				uint32_t sock_idx = rph % nr;
				return snap->spread_tbl[(sock_idx < tc) ? sock_idx : (sock_idx % tc)];
			}
		}
	}
	return snap->flow_tbl[d->dst_port % tc];
}

/* Cold-path bounded same-L3 spillover: invoked ONLY when home_th->rxq[wid]
 * actually reaches MC_RXQ_SPILL_THRESH after a fresh tail poll.
 * Caps every peer rxq at MC_RXQ_PEER_CAP (1024) so all same-L3 rxqs combined
 * never trap >50% of the worker's 8192 RX slots (preventing slot_empty). */
static __attribute__((noinline)) struct thread *mc_l3_spill_select(struct mc_worker *w, struct proc *p,
						  const struct mc_active_snap *snap,
						  uint16_t home_kt, uint32_t rss_hash,
						  bool *drop_out)
{
	uint16_t wid = w->id;
	struct thread *home_th = &p->threads[home_kt];
	uint32_t nsock = p->runtime_info
		? __atomic_load_n(&p->runtime_info->udp_active_sockets, __ATOMIC_RELAXED)
		: 0U;

	/* Bound total in-flight rxq occupancy per worker to <= 50% of 8192 RX slots */
	uint32_t peer_cap = MC_RXQ_PEER_CAP;
	if (snap->active_count > 4U) {
		uint32_t budget = (IOK_MC_RX_SLOTS_PER_WORKER / 2U) / snap->active_count;
		if (budget < 256U)
			budget = 256U;
		if (budget < peer_cap)
			peer_cap = budget;
	}

	/* When every active kthread already owns >= 1 socket, never steal capacity from
	 * another socket's home kthread; still enforce soft cap to prevent slot_empty. */
	if (nsock >= snap->active_count) {
		if (lrpc_get_cached_length(&home_th->rxq[wid]) >= peer_cap)
			*drop_out = true;
		return home_th;
	}

	uint16_t peer_cnt = snap->l3_grp_cnt[home_kt];
	if (peer_cnt <= 1U) {
		if (lrpc_get_cached_length(&home_th->rxq[wid]) >= peer_cap)
			*drop_out = true;
		return home_th;
	}

	/* Only spill onto genuinely unassigned same-L3 peers (spread_rank >= nsock),
	 * never onto another socket's home kthread. */
	uint16_t peer_off = snap->l3_grp_off[home_kt];
	uint16_t elig[NCPU];
	uint16_t n_elig = 0;
	for (uint16_t i = 0; i < peer_cnt; i++) {
		uint16_t pk = snap->l3_members[peer_off + i];
		if (pk == home_kt || snap->spread_rank[pk] >= nsock)
			elig[n_elig++] = pk;
	}
	if (n_elig <= 1U) {
		if (lrpc_get_cached_length(&home_th->rxq[wid]) >= peer_cap)
			*drop_out = true;
		return home_th;
	}

	uint32_t sh = rss_hash ^ (rss_hash >> 11);
	uint16_t cand_kt = elig[sh % n_elig];
	struct thread *cand_th = &p->threads[cand_kt];
	if (mc_rxq_depth_fresh(&cand_th->rxq[wid], peer_cap) < peer_cap) {
		if (cand_kt != home_kt)
			w->st.kth_l3_spill++;
		return cand_th;
	}

	uint32_t best_d = peer_cap;
	uint16_t best_kt = home_kt;
	for (uint16_t i = 0; i < n_elig; i++) {
		uint16_t pk = elig[i];
		uint32_t pd = mc_rxq_depth_fresh(&p->threads[pk].rxq[wid], peer_cap);
		if (pd < best_d) {
			best_d = pd;
			best_kt = pk;
		}
	}
	if (best_d >= peer_cap) {
		*drop_out = true;
		return home_th;
	}
	if (best_kt != home_kt)
		w->st.kth_l3_spill++;
	return &p->threads[best_kt];
}

/* Fast-path home kthread selection (zero extra cache lines on healthy queues):
 *   - Non-UDP (ARP / ICMP): per-flow rss_hash affinity
 *   - UDP single-socket (nr == 1): bind-balanced affinity slot (collision-free)
 *   - UDP SO_REUSEPORT (nr > 1): 4-tuple hash aligned 1:1 with Runtime trans_lookup() */
static inline struct thread *mc_pick_rx_thread(struct mc_worker *w, struct proc *p,
					       const struct mc_active_snap *snap,
					       uint16_t tc, const struct mc_task_desc *d,
					       bool *wake_needed)
{
	if (unlikely(snap->active_count == 0)) {
		*wake_needed = true;
		return &p->threads[0];
	}

	if (unlikely(!d->is_udp))
		return &p->threads[snap->flow_tbl[d->rss_hash % tc]];

	bool sock_hit = false;
	uint16_t home_kt = mc_udp_home_kt(p, snap, tc, d, &sock_hit);
	if (sock_hit)
		w->st.kth_sock_hit++;
	return &p->threads[home_kt];
}

static __attribute__((unused)) void mc_deliver_desc(struct mc_worker *w, struct proc *p, struct mc_proc *mp,
			    const struct mc_task_desc *d, bool account_inflight)
{
	struct mc_slot_pool *sp = &mp->rx_slots[w->id];
	char *slot_ptr;
	shmptr_t slot_shm;
	uint16_t slot_idx;
	bool wake_needed = false;
	(void)account_inflight;

	if (unlikely(d->pkt_len > MC_MAX_PAYLOAD_LEN || p->kill ||
		     __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE))) {
		w->st.e_drop++;
		rte_pktmbuf_free(d->mbuf);
		return;
	}
	if (unlikely(!mc_slot_alloc(sp, &slot_ptr, &slot_shm, &slot_idx))) {
		mc_drain_txcmdq_proc(w, p, mp);
		if (unlikely(!mc_slot_alloc(sp, &slot_ptr, &slot_shm, &slot_idx))) {
			w->st.e_slot_empty++;
			w->st.e_drop++;
			rte_pktmbuf_free(d->mbuf);
			return;
		}
	}
	if (likely(d->mbuf->nb_segs == 1)) {
		rte_memcpy(slot_ptr + IOK_MC_RX_DATA_OFFSET,
			   rte_pktmbuf_mtod(d->mbuf, const void *), d->pkt_len);
	} else {
		const void *rd = rte_pktmbuf_read(d->mbuf, 0, d->pkt_len,
						  slot_ptr + IOK_MC_RX_DATA_OFFSET);
		if (unlikely(!rd)) {
			mc_slot_undo_alloc(sp, slot_idx);
			w->st.e_drop++;
			rte_pktmbuf_free(d->mbuf);
			return;
		}
		if (rd != slot_ptr + IOK_MC_RX_DATA_OFFSET)
			rte_memcpy(slot_ptr + IOK_MC_RX_DATA_OFFSET, rd, d->pkt_len);
	}

	uint32_t sidx = __atomic_load_n(&mp->core_snap_idx, __ATOMIC_ACQUIRE) & 1U;
	struct thread *th = mc_pick_rx_thread(w, p, &mp->core_snap[sidx], p->thread_count,
					      d, &wake_needed);
	union rxq_cmd cmd = {0};
	cmd.rxcmd = RX_NET_RECV;
	cmd.len = d->pkt_len;
	cmd.csum_type = d->csum_type;

	if (unlikely(!lrpc_send(&th->rxq[w->id], cmd.lrpc_cmd, slot_shm))) {
		mc_slot_undo_alloc(sp, slot_idx);
		w->st.e_rxq_full++;
		w->st.e_drop++;
	} else if (unlikely(wake_needed)) {
		mc_notify_thread(p, mp, th);
	}
	rte_pktmbuf_free(d->mbuf);
}

static void mc_deliver_batch_ex(struct mc_worker *w, struct proc *p, struct mc_proc *mp,
			        const struct mc_task_desc *descs, uint32_t n,
			        bool account_inflight)
{
	struct rte_mbuf *free_bufs[MC_RX_BURST_SIZE];
	struct thread *tx_th[MC_RX_BURST_SIZE];
	union rxq_cmd tx_cmd[MC_RX_BURST_SIZE];
	shmptr_t tx_shm[MC_RX_BURST_SIZE];
	uint16_t tx_idx[MC_RX_BURST_SIZE];
	uint32_t tx_hash[MC_RX_BURST_SIZE];
	uint8_t tx_udp[MC_RX_BURST_SIZE];
	uint32_t n_send = 0;
	uint16_t wid = w->id;
	struct mc_slot_pool *sp = &mp->rx_slots[wid];

	for (uint32_t i = 0; i < n; i++)
		free_bufs[i] = descs[i].mbuf;

	if (unlikely(p->kill || __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE))) {
		w->st.e_drop += n;
		goto out_free;
	}

	if (unlikely(sp->free_top < n))
		mc_drain_txcmdq_proc(w, p, mp);

	uint32_t sidx = __atomic_load_n(&mp->core_snap_idx, __ATOMIC_ACQUIRE) & 1U;
	const struct mc_active_snap *snap = &mp->core_snap[sidx];
	uint16_t tc = p->thread_count;
	bool need_wake_any = false;
	uint32_t pf_init = MIN(n, 4U);

	for (uint32_t i = 0; i < pf_init; i++) {
		__builtin_prefetch(rte_pktmbuf_mtod(free_bufs[i], const void *), 0, 0);
		if (sp->free_top > i) {
			uint16_t idx = sp->free_stack[sp->free_top - 1U - i];
			__builtin_prefetch(sp->base_ptr + (size_t)idx * IOK_MC_RX_SLOT_SIZE +
					   IOK_MC_RX_DATA_OFFSET, 1, 1);
		}
	}

	for (uint32_t i = 0; i < n; i++) {
		const struct mc_task_desc *d = &descs[i];
		struct rte_mbuf *m = free_bufs[i];
		char *slot_ptr;
		shmptr_t slot_shm;
		uint16_t slot_idx;

		if (i + 4U < n) {
			__builtin_prefetch(rte_pktmbuf_mtod(free_bufs[i + 4U], const void *), 0, 0);
			if (sp->free_top > 4U) {
				uint16_t pf_idx = sp->free_stack[sp->free_top - 5U];
				__builtin_prefetch(sp->base_ptr +
						   (size_t)pf_idx * IOK_MC_RX_SLOT_SIZE +
						   IOK_MC_RX_DATA_OFFSET, 1, 1);
			}
		}

		if (unlikely(d->pkt_len > MC_MAX_PAYLOAD_LEN)) {
			w->st.e_drop++;
			continue;
		}
		if (unlikely(!mc_slot_alloc(sp, &slot_ptr, &slot_shm, &slot_idx))) {
			w->st.e_slot_empty++;
			w->st.e_drop++;
			continue;
		}

		char *dst = slot_ptr + IOK_MC_RX_DATA_OFFSET;
		if (likely(m->nb_segs == 1)) {
			rte_memcpy(dst, rte_pktmbuf_mtod(m, const void *), d->pkt_len);
		} else {
			const void *rd = rte_pktmbuf_read(m, 0, d->pkt_len, dst);
			if (unlikely(!rd)) {
				mc_slot_undo_alloc(sp, slot_idx);
				w->st.e_drop++;
				continue;
			}
			if (rd != dst)
				rte_memcpy(dst, rd, d->pkt_len);
		}

		tx_th[n_send] = mc_pick_rx_thread(w, p, snap, tc, d, &need_wake_any);
		tx_cmd[n_send].lrpc_cmd = 0;
		tx_cmd[n_send].rxcmd = RX_NET_RECV;
		tx_cmd[n_send].len = d->pkt_len;
		tx_cmd[n_send].csum_type = d->csum_type;
		tx_shm[n_send] = slot_shm;
		tx_idx[n_send] = slot_idx;
		tx_hash[n_send] = d->rss_hash;
		tx_udp[n_send] = d->is_udp;
		n_send++;
	}

	for (uint32_t i = 0; i < n_send; i++) {
		struct thread *th = tx_th[i];
		struct lrpc_chan_out *q = &th->rxq[wid];
		if (unlikely(tx_udp[i] && lrpc_get_cached_length(q) >= MC_RXQ_SPILL_THRESH)) {
			lrpc_poll_send_tail(q);
			if (unlikely(lrpc_get_cached_length(q) >= MC_RXQ_SPILL_THRESH)) {
				bool drop_pkt = false;
				uint16_t hkt = (uint16_t)(th - p->threads);
				th = mc_l3_spill_select(w, p, snap, hkt, tx_hash[i], &drop_pkt);
				if (unlikely(drop_pkt)) {
					mc_slot_undo_alloc(sp, tx_idx[i]);
					w->st.e_rxq_full++;
					w->st.e_drop++;
					continue;
				}
				q = &th->rxq[wid];
			}
		}
		if (unlikely(!lrpc_send(q, tx_cmd[i].lrpc_cmd, tx_shm[i]))) {
			mc_slot_undo_alloc(sp, tx_idx[i]);
			w->st.e_rxq_full++;
			w->st.e_drop++;
		}
	}

	if (unlikely(need_wake_any))
		mc_notify_thread(p, mp, &p->threads[0]);

out_free:
	rte_pktmbuf_free_bulk(free_bufs, n);
	if (likely(account_inflight))
		__atomic_fetch_sub(&w->inflight_mbufs, n, __ATOMIC_RELEASE);
}

static inline void mc_deliver_batch(struct mc_worker *w, struct proc *p, struct mc_proc *mp,
				    const struct mc_task_desc *descs, uint32_t n)
{
	mc_deliver_batch_ex(w, p, mp, descs, n, true);
}

/* ---------------- Per-worker TX & completion handling ---------------- */

static bool mc_send_tx_compl_now(struct mc_worker *w, struct proc *p, struct thread *th,
				 unsigned long completion_data)
{
	struct mc_proc *mp = p->mc;
	struct thread *target = th;
	union rxq_cmd cmd = {0};

	if (unlikely(!mp || p->kill || __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE)))
		return true;

	cmd.rxcmd = RX_NET_COMPLETE;
	if (unlikely(!ACCESS_ONCE(target->active))) {
		uint32_t sidx = __atomic_load_n(&mp->core_snap_idx, __ATOMIC_ACQUIRE) & 1U;
		const struct mc_active_snap *snap = &mp->core_snap[sidx];
		if (snap->active_count > 0)
			target = &p->threads[snap->active_ids[w->udp_rr++ % snap->active_count]];
		else
			target = &p->threads[0];
	}

	if (likely(lrpc_send(&target->rxq[w->id], cmd.lrpc_cmd, completion_data))) {
		if (unlikely(ACCESS_ONCE(target->next_poll_tsc) == UINT64_MAX))
			mc_notify_thread(p, mp, target);
		return true;
	}
	return false;
}

bool mc_tx_send_completion(void *obj)
{
	struct rte_mbuf *buf = (struct rte_mbuf *)obj;
	struct tx_pktmbuf_priv *priv = rte_mbuf_to_priv(buf);
	struct proc *p = priv->p;
	struct thread *th;
	unsigned long compl;
	struct mc_worker *w;

	if (unlikely(!p))
		return true;

	th = priv->th;
	compl = priv->completion_data;
	w = &mc_workers[priv->worker_id];
	priv->p = NULL;
	__atomic_sub_fetch(&w->inflight_tx, 1, __ATOMIC_RELEASE);

	if (unlikely(p->kill || (p->mc && __atomic_load_n(&p->mc->detaching, __ATOMIC_ACQUIRE)))) {
		proc_put(p);
		return true;
	}

	if (likely(w->compl_head == w->compl_tail) &&
	    likely(mc_send_tx_compl_now(w, p, th, compl))) {
		proc_put(p);
		STAT_INC(COMPLETION_ENQUEUED, 1);
		return true;
	}

	if (unlikely(w->compl_tail - w->compl_head >= MC_COMPL_OVF_SIZE)) {
		log_warn_ratelimited("mc: w%u completion overflow ring full", w->id);
		proc_put(p);
		STAT_INC(TX_COMPLETION_OVERFLOW, 1);
		return false;
	}

	struct mc_tx_compl_item *it = &w->compl_ovf[w->compl_tail & w->compl_mask];
	it->p = p;
	it->th = th;
	it->completion_data = compl;
	w->compl_tail++;
	STAT_INC(TX_COMPLETION_OVERFLOW, 1);
	return true;
}

static bool mc_drain_compl_ovf(struct mc_worker *w, int max_n)
{
	int drained = 0;

	while (drained < max_n && w->compl_head != w->compl_tail) {
		struct mc_tx_compl_item *it = &w->compl_ovf[w->compl_head & w->compl_mask];
		if (!mc_send_tx_compl_now(w, it->p, it->th, it->completion_data))
			break;
		proc_put(it->p);
		it->p = NULL;
		w->compl_head++;
		drained++;
	}
	if (drained > 0)
		STAT_INC(COMPLETION_DRAINED, drained);
	return drained > 0;
}

static void mc_tx_reclaim_hw(struct mc_worker *w)
{
	int ret;

	if (w->tx_cleanup_unsupported ||
	    __atomic_load_n(&w->inflight_tx, __ATOMIC_RELAXED) == 0)
		return;
	ret = rte_eth_tx_done_cleanup(dp.port, w->id, 0);
	if (unlikely(ret == -ENOTSUP))
		w->tx_cleanup_unsupported = true;
}

static void mc_loopback_one(struct mc_worker *w, struct rte_mbuf *src, uint32_t hint_ip)
{
	uint32_t len = rte_pktmbuf_pkt_len(src);
	struct rte_mbuf *copy = rte_pktmbuf_alloc(dp.rx_mbuf_pool);
	struct proc *dst_p;
	uint32_t dst_ip = hint_ip;
	uint16_t dst_w = 0;

	if (unlikely(!copy || len > rte_pktmbuf_tailroom(copy))) {
		if (copy)
			rte_pktmbuf_free(copy);
		log_warn_ratelimited("mc: w%u loopback mbuf alloc failed", w->id);
		rte_pktmbuf_free(src);
		return;
	}

	char *dst = rte_pktmbuf_append(copy, (uint16_t)len);
	rte_memcpy(dst, rte_pktmbuf_mtod(src, const void *), len);
	copy->hash.rss = src->hash.rss;
	copy->ol_flags = (src->ol_flags & RTE_MBUF_F_RX_RSS_HASH) | RTE_MBUF_F_RX_IP_CKSUM_GOOD;

	if (dst_ip == 0 && len >= sizeof(struct rte_ether_hdr)) {
		const struct rte_ether_hdr *eth = (const struct rte_ether_hdr *)dst;
		uint16_t etype = rte_be_to_cpu_16(eth->ether_type);
		if (etype == RTE_ETHER_TYPE_IPV4 &&
		    len >= sizeof(*eth) + sizeof(struct rte_ipv4_hdr)) {
			const struct rte_ipv4_hdr *ip = (const struct rte_ipv4_hdr *)(eth + 1);
			dst_ip = rte_be_to_cpu_32(ip->dst_addr);
		} else if (etype == RTE_ETHER_TYPE_ARP &&
			   len >= sizeof(*eth) + sizeof(struct rte_arp_hdr)) {
			const struct rte_arp_hdr *arp = (const struct rte_arp_hdr *)(eth + 1);
			dst_ip = rte_be_to_cpu_32(arp->arp_data.arp_tip);
		}
	}

	/* Free sender mbuf strictly on owning worker thread w (SPSC completion pool). */
	rte_pktmbuf_free(src);

	dst_p = mc_lookup_all(dst_ip);
	if (unlikely(!dst_p || !dst_p->mc)) {
		rte_pktmbuf_free(copy);
		return;
	}
	uint64_t rmask = __atomic_load_n(&dst_p->mc->rss_mask, __ATOMIC_ACQUIRE);
	dst_w = mc_pick_queue_from_mask(rmask, copy->hash.rss);
	if (unlikely(!mc_inject_push(&mc_workers[dst_w].inject_q, copy)))
		rte_pktmbuf_free(copy);
}

static bool mc_try_own_txq(struct mc_proc *mp, uint16_t k, uint16_t wid, bool release_only)
{
	uint16_t cur = __atomic_load_n(&mp->tx_owner[k].cur, __ATOMIC_ACQUIRE);
	uint16_t want = __atomic_load_n(&mp->tx_owner[k].want, __ATOMIC_ACQUIRE);

	if (cur == wid) {
		if (unlikely(release_only || want != wid)) {
			__atomic_store_n(&mp->tx_owner[k].cur, MC_OWNER_NONE, __ATOMIC_RELEASE);
			return false;
		}
		return true;
	}
	if (!release_only && cur == MC_OWNER_NONE && want == wid) {
		return __atomic_compare_exchange_n(&mp->tx_owner[k].cur, &cur, wid,
						   false, __ATOMIC_ACQ_REL,
						   __ATOMIC_RELAXED);
	}
	return false;
}

static bool mc_tx_poll_proc(struct mc_worker *w, struct proc *p, struct mc_proc *mp,
			    bool release_only)
{
	struct rte_mbuf *bufs[IOKERNEL_TX_BURST_SIZE];
	union txpkt_xmit_cmd cmds[IOKERNEL_TX_BURST_SIZE];
	unsigned long compls[IOKERNEL_TX_BURST_SIZE];
	char *ptrs[IOKERNEL_TX_BURST_SIZE];
	struct thread *ths[IOKERNEL_TX_BURST_SIZE];
	uint16_t hashes[IOKERNEL_TX_BURST_SIZE];
	uint16_t n_pkts = 0;
	int budget;

	if (unlikely(p->kill || __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE)))
		release_only = true;

	bool avail_checked = false;
	budget = IOKERNEL_TX_BURST_SIZE - w->n_pending_tx;

	uint16_t tc = p->thread_count;
	uint16_t start_k = tc ? (uint16_t)(w->tx_rr++ % tc) : 0;
	int per_k_cap = (tc > 1) ? 16 : budget;

	for (uint16_t step = 0; step < tc; step++) {
		uint16_t k = (uint16_t)((start_k + step) % tc);
		if (!mc_try_own_txq(mp, k, w->id, release_only))
			continue;
		struct thread *th = &p->threads[k];
		if (budget <= 0 || lrpc_empty(&th->txpktq))
			continue;
		if (unlikely(!avail_checked)) {
			unsigned int avail = rte_mempool_avail_count(w->tx_mbuf_pool);
			if (avail == 0) {
				mc_tx_reclaim_hw(w);
				avail = rte_mempool_avail_count(w->tx_mbuf_pool);
			}
			if ((unsigned int)budget > avail)
				budget = (int)avail;
			avail_checked = true;
		}
		int k_lim = MIN(budget, per_k_cap);
		while (k_lim > 0) {
			union txpkt_xmit_cmd cmd;
			unsigned long raw_payload;
			if (!lrpc_recv(&th->txpktq, &cmd.lrpc_cmd, &raw_payload))
				break;
			assert(cmd.txcmd == TXPKT_NET_XMIT);
			uint16_t hash = (uint16_t)rss_from_txpkt_payload(raw_payload);
			unsigned long compl = ptr_from_txpkt_payload(raw_payload);
			char *ptr = shmptr_to_ptr(&p->region, compl, cmd.len);
			if (unlikely(!ptr)) {
				log_warn_ratelimited("mc: w%u bad tx shmptr from pid %d",
						     w->id, p->pid);
				__atomic_store_n(&mc_dp_error[p->uniqid], 1, __ATOMIC_RELEASE);
				break;
			}
			cmds[n_pkts] = cmd;
			compls[n_pkts] = compl;
			ptrs[n_pkts] = ptr;
			ths[n_pkts] = th;
			hashes[n_pkts] = hash;
			n_pkts++;
			budget--;
			k_lim--;
		}
	}

	if (n_pkts == 0)
		return false;

	if (unlikely(rte_mempool_get_bulk(w->tx_mbuf_pool, (void **)bufs, n_pkts) != 0)) {
		STAT_INC(TX_COMPLETION_FAIL, n_pkts);
		log_warn_ratelimited("mc: w%u unexpected tx_mbuf_pool exhaustion", w->id);
		return true;
	}

	__atomic_add_fetch(&w->inflight_tx, n_pkts, __ATOMIC_RELAXED);
	w->st.tx_pkts += n_pkts;

	for (uint16_t i = 0; i < n_pkts; i++) {
		uint32_t hint_ip = (cmds[i].olflags & TXFLAG_LOCAL_HINT) ? cmds[i].dst_ip : 0;
		mc_tx_prepare_mbuf(bufs[i], ths[i], cmds[i], compls[i], ptrs[i],
				   hashes[i], w->id);
		if (dp.loopback_en &&
		    (cmds[i].olflags & (TXFLAG_LOCAL | TXFLAG_BROADCAST))) {
			if (cmds[i].olflags & TXFLAG_BROADCAST) {
				rte_mbuf_refcnt_set(bufs[i], 2);
				w->pending_tx[w->n_pending_tx++] = bufs[i];
			}
			mc_loopback_one(w, bufs[i], hint_ip);
		} else {
			w->pending_tx[w->n_pending_tx++] = bufs[i];
		}
	}
	return true;
}

static bool mc_tx_flush(struct mc_worker *w)
{
	uint16_t sent;

	if (w->n_pending_tx == 0)
		return false;
	sent = rte_eth_tx_burst(dp.port, w->id, w->pending_tx, w->n_pending_tx);
	w->st.tx_calls++;
	if (unlikely(sent < w->n_pending_tx)) {
		uint16_t rem = w->n_pending_tx - sent;
		w->st.tx_backpressure++;
		for (uint16_t i = 0; i < rem; i++)
			w->pending_tx[i] = w->pending_tx[sent + i];
		w->n_pending_tx = rem;
	} else {
		w->n_pending_tx = 0;
	}
	return sent > 0;
}

/* ---------------- Hot-flow steering request enqueue ---------------- */

static void mc_enqueue_hotflow(struct mc_worker *w, struct mc_worker *victim,
			       struct proc *p, const struct mc_flow_key *key,
			       uint32_t epoch)
{
	uint32_t head = __atomic_load_n(&w->hotflow_q.head, __ATOMIC_ACQUIRE);
	uint32_t tail = w->hotflow_q.tail;

	if (unlikely(tail - head >= MC_HOTFLOW_Q_SIZE)) {
		__atomic_store_n(&victim->hot_flow.state, MC_HF_EMPTY, __ATOMIC_RELEASE);
		return;
	}

	struct mc_hotflow_req *r = &w->hotflow_q.items[tail & MC_HOTFLOW_Q_MASK];
	r->epoch = epoch;
	r->src_w = victim->id;
	r->dst_w = w->id;
	r->p = proc_get(p);
	r->key = *key;
	__atomic_store_n(&w->hotflow_q.tail, tail + 1U, __ATOMIC_RELEASE);
	w->st.hotflow_reqs++;

	uint64_t one = 1;
	ssize_t wr = write(data_to_control_efd, &one, sizeof(one));
	(void)wr;
}

/* ---------------- Shared worker W0 step (native direct forward) ---------------- */

static bool mc_step_shared(struct mc_worker *w)
{
	struct rte_mbuf *bufs[MC_RX_BURST_SIZE];
	struct mc_task_desc run[MC_RX_BURST_SIZE];
	uint16_t nb_rx, n_inj;
	bool work = false;

	nb_rx = rte_eth_rx_burst(dp.port, 0, bufs, MC_RX_BURST_SIZE);
	if (nb_rx < MC_RX_BURST_SIZE) {
		n_inj = mc_inject_pop_bulk(&w->inject_q, bufs + nb_rx, MC_RX_BURST_SIZE - nb_rx);
		nb_rx += n_inj;
	}

	if (nb_rx > 0) {
		struct proc *cur_p = NULL;
		uint16_t nrun = 0;

		work = true;
		w->st.rx_pkts += nb_rx;
		w->st.rx_calls++;
		if (nb_rx == MC_RX_BURST_SIZE)
			w->st.rx_full_bursts++;

		for (uint16_t i = 0; i < nb_rx; i++) {
			struct mc_task_desc d;
			bool is_arp = false;
			if (i + 4 < nb_rx) {
				prefetch(bufs[i + 4]);
				prefetch(rte_pktmbuf_mtod(bufs[i + 4], char *));
			}
			if (unlikely(!mc_parse_mbuf(bufs[i], &d, &is_arp))) {
				rte_pktmbuf_free(bufs[i]);
				STAT_INC(RX_UNHANDLED, 1);
				continue;
			}
			struct proc *p = mc_lookup_shared(d.dst_ip);
			if (unlikely(!p)) {
				if (is_arp) {
					struct proc *ap = mc_lookup_all(d.dst_ip);
					if (ap && ap->mc) {
						uint64_t rmask = __atomic_load_n(&ap->mc->rss_mask,
										 __ATOMIC_ACQUIRE);
						uint16_t dw = mc_pick_queue_from_mask(rmask, d.rss_hash);
						if (dw != 0 &&
						    mc_inject_push(&mc_workers[dw].inject_q, bufs[i]))
							continue;
					}
				}
				rte_pktmbuf_free(bufs[i]);
				STAT_INC(RX_UNREGISTERED_MAC, 1);
				continue;
			}
			if (p == cur_p) {
				run[nrun++] = d;
			} else {
				if (nrun) {
					cur_p->mc->shared_pkts += nrun;
					mc_deliver_batch_ex(w, cur_p, cur_p->mc, run, nrun, false);
				}
				cur_p = p;
				run[0] = d;
				nrun = 1;
			}
		}
		if (nrun) {
			cur_p->mc->shared_pkts += nrun;
			mc_deliver_batch_ex(w, cur_p, cur_p->mc, run, nrun, false);
		}
	}

	mc_tx_reclaim_hw(w);
	if (unlikely(w->compl_head != w->compl_tail))
		work |= mc_drain_compl_ovf(w, IOKERNEL_OVERFLOW_BATCH_DRAIN);

	uint32_t lidx = __atomic_load_n(&mc_all_list_idx, __ATOMIC_ACQUIRE) & 1U;
	const struct mc_proc_list_snap *list = &mc_all_lists[lidx];
	bool poll_tx = !work || w->n_pending_tx > 0 || (w->st.loops & 3U) == 0;
	bool poll_cmd_tick = !work || (w->st.loops & 7U) == 0;
	for (uint16_t i = 0; i < list->nr; i++) {
		struct proc *p = list->procs[i];
		struct mc_proc *mp = p->mc;
		if (unlikely(!mp))
			continue;
		if ((__atomic_load_n(&mp->poll_mask, __ATOMIC_ACQUIRE) & 1ULL) &&
		    (poll_cmd_tick || mp->rx_slots[0].free_top < (IOK_MC_RX_SLOTS_PER_WORKER * 3U) / 4U))
			work |= mc_drain_txcmdq_proc(w, p, mp);
		if (poll_tx)
			work |= mc_tx_poll_proc(w, p, mp, false);
	}
	if (unlikely(w->n_pending_tx > 0))
		work |= mc_tx_flush(w);
	return work;
}

/* ---------------- Dedicated LC worker step (sbb cooperation) ---------------- */

static void mc_ab_flush_free(struct mc_worker *w, struct mc_active_buffer *ab)
{
	struct rte_mbuf *to_free[64];

	for (;;) {
		uint16_t n = 0;
		spin_lock(&ab->lock);
		while (n < 64 && ab->count > 0) {
			uint32_t idx = ab->head & MC_ACTIVE_BUF_MASK;
			to_free[n++] = ab->slots[idx].mbuf;
			memset(&ab->slots[idx], 0, sizeof(struct mc_task_desc));
			ab->head++;
			ab->count--;
		}
		spin_unlock(&ab->lock);
		if (n == 0)
			break;
		rte_pktmbuf_free_bulk(to_free, n);
		__atomic_fetch_sub(&w->inflight_mbufs, n, __ATOMIC_RELEASE);
		w->st.e_drop += n;
	}
}

static bool mc_all_tx_released(const struct proc *p, const struct mc_proc *mp, uint16_t wid)
{
	for (uint16_t k = 0; k < p->thread_count; k++) {
		if (__atomic_load_n(&mp->tx_owner[k].cur, __ATOMIC_ACQUIRE) == wid)
			return false;
	}
	return true;
}

static bool mc_step_dedicated(struct mc_worker *w, bool draining)
{
	struct proc *p = __atomic_load_n(&w->owner_proc, __ATOMIC_ACQUIRE);
	struct mc_proc *mp;
	struct mc_active_buffer *ab;
	struct rte_mbuf *raw[MC_RX_BURST_SIZE];
	struct mc_task_desc parsed[MC_RX_BURST_SIZE];
	struct mc_task_desc batch[MC_STEAL_MAX_BATCH];
	uint16_t nb_rx, n_inj, n_valid = 0;
	uint32_t pulled = 0, ab_cnt = 0;
	bool work = false;
	uint64_t now_tsc = rdtsc();

	if (unlikely(!p || !p->mc || !p->mc->active_buffers))
		return false;
	mp = p->mc;
	ab = &mp->active_buffers[w->id];

	/* Emergency drain abort requested by sched_poll() after T_drain_max */
	if (unlikely(draining && __atomic_load_n(&w->force_drop, __ATOMIC_ACQUIRE))) {
		mc_inject_flush_free(&w->inject_q);
		mc_ab_flush_free(w, ab);
		mc_tx_poll_proc(w, p, mp, true);
		if (w->n_pending_tx > 0) {
			rte_pktmbuf_free_bulk(w->pending_tx, w->n_pending_tx);
			w->n_pending_tx = 0;
		}
		mc_tx_reclaim_hw(w);
		while (w->compl_head != w->compl_tail) {
			struct mc_tx_compl_item *it = &w->compl_ovf[w->compl_head & w->compl_mask];
			if (it->p)
				proc_put(it->p);
			it->p = NULL;
			w->compl_head++;
		}
		if (__atomic_load_n(&w->inflight_mbufs, __ATOMIC_ACQUIRE) == 0 &&
		    (__atomic_load_n(&w->inflight_tx, __ATOMIC_ACQUIRE) == 0 ||
		     w->tx_cleanup_unsupported)) {
			__atomic_store_n(&w->force_done, true, __ATOMIC_RELEASE);
		}
		return true;
	}

	uint32_t midx_cur = __atomic_load_n(&mp->member_snap_idx, __ATOMIC_ACQUIRE) & 1U;
	const struct mc_member_snap *ms_cur = &mp->member_snap[midx_cur];
	bool solo_worker = (ms_cur->nr_members <= 1);
	uint64_t my_bit = 1ULL << w->id;
	uint64_t idle_others = (__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) &
				ms_cur->active_mask) & ~my_bit;
	bool bypass_ab = solo_worker || (idle_others == 0ULL);
	uint32_t ab_pre = __atomic_load_n(&ab->count, __ATOMIC_RELAXED);
	uint16_t rx_cap = MC_RX_BURST_SIZE;
	if (!bypass_ab && ab_pre > MC_ACTIVE_BUF_SIZE - (MC_RX_BURST_SIZE - MC_LOCAL_QUOTA)) {
		/* Backpressure to the NIC HW RX ring instead of dropping spilled descriptors. */
		rx_cap = 0;
	}

	/* Phase 1: burst from dedicated hw_rxq + loopback/ARP inject ring */
	nb_rx = rx_cap ? rte_eth_rx_burst(dp.port, w->id, raw, rx_cap) : 0;
	if (nb_rx < rx_cap) {
		n_inj = mc_inject_pop_bulk(&w->inject_q, raw + nb_rx, rx_cap - nb_rx);
		nb_rx += n_inj;
	}

	if (nb_rx > 0) {
		uint16_t n_bad = 0;
		work = true;
		__atomic_fetch_add(&w->inflight_mbufs, nb_rx, __ATOMIC_RELAXED);
		w->st.rx_pkts += nb_rx;
		w->st.rx_calls++;
		if (nb_rx == MC_RX_BURST_SIZE)
			w->st.rx_full_bursts++;

		for (uint16_t i = 0; i < nb_rx; i++) {
			bool is_arp = false;
			if (i + 4 < nb_rx) {
				prefetch(raw[i + 4]);
				prefetch(rte_pktmbuf_mtod(raw[i + 4], char *));
			}
			if (unlikely(!mc_parse_mbuf(raw[i], &parsed[n_valid], &is_arp) ||
				     parsed[n_valid].dst_ip != p->ip_addr)) {
				rte_pktmbuf_free(raw[i]);
				n_bad++;
				continue;
			}
			if (unlikely(!solo_worker && (i & 3U) == 0 && parsed[n_valid].is_udp))
				mc_tracker_add(&w->tracker, &parsed[n_valid]);
			n_valid++;
		}
		if (unlikely(n_bad > 0)) {
			__atomic_fetch_sub(&w->inflight_mbufs, n_bad, __ATOMIC_RELEASE);
			w->st.e_drop += n_bad;
		}
	}

	/* Phase 2: lockless fast path (bypass or <= MC_LOCAL_QUOTA) or spill-first */
	if (n_valid > 0) {
		if (bypass_ab || n_valid <= MC_LOCAL_QUOTA) {
			mc_deliver_batch(w, p, mp, parsed, n_valid);
		} else {
			uint16_t spill = n_valid - MC_LOCAL_QUOTA;
			uint16_t pushed = 0;

			spin_lock(&ab->lock);
			while (pushed < spill && ab->count < MC_ACTIVE_BUF_SIZE) {
				ab->slots[ab->tail & MC_ACTIVE_BUF_MASK] =
					parsed[MC_LOCAL_QUOTA + pushed];
				ab->tail++;
				ab->count++;
				pushed++;
			}
			ab_cnt = ab->count;
			spin_unlock(&ab->lock);

			if (unlikely(pushed < spill)) {
				uint16_t drop_n = spill - pushed;
				for (uint16_t i = pushed; i < spill; i++)
					rte_pktmbuf_free(parsed[MC_LOCAL_QUOTA + i].mbuf);
				__atomic_fetch_sub(&w->inflight_mbufs, drop_n, __ATOMIC_RELEASE);
				w->st.e_cpu++;
				w->st.e_drop += drop_n;
			}

			mc_deliver_batch(w, p, mp, parsed, MC_LOCAL_QUOTA);
		}
	}

	/* Pull from own active_buffer head (16 normally, 32 while pacing full buffer) */
	if (__atomic_load_n(&ab->count, __ATOMIC_RELAXED) > 0) {
		uint32_t pull_lim = (rx_cap == 0) ? MC_STEAL_MAX_BATCH : MC_LOCAL_QUOTA;
		spin_lock(&ab->lock);
		while (pulled < pull_lim && ab->count > 0) {
			uint32_t idx = ab->head & MC_ACTIVE_BUF_MASK;
			batch[pulled++] = ab->slots[idx];
			ab->slots[idx].mbuf = NULL;
			ab->head++;
			ab->count--;
		}
		ab_cnt = ab->count;
		spin_unlock(&ab->lock);

		if (pulled > 0) {
			work = true;
			mc_deliver_batch(w, p, mp, batch, pulled);
		}
	}

	/* Streak-based lockless load_state maintenance + state-change-only idle_worker_mask */
	if (unlikely(draining)) {
		if (unlikely(__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) & my_bit))
			__atomic_fetch_and(&mp->idle_worker_mask, ~my_bit, __ATOMIC_RELEASE);
	}
	if (nb_rx >= MC_HIGH_RX_THRESH || ab_cnt >= MC_AB_OVER_THRESH) {
		w->high_rx_streak++;
		w->low_rx_streak = 0;
		if (w->high_rx_streak >= MC_K_OVER || ab_cnt >= MC_AB_OVER_THRESH) {
			__atomic_store_n(&w->load_state, MC_LOAD_OVERLOADED, __ATOMIC_RELEASE);
			if (unlikely(__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) & my_bit))
				__atomic_fetch_and(&mp->idle_worker_mask, ~my_bit, __ATOMIC_RELEASE);
			if (nb_rx == MC_RX_BURST_SIZE || ab_cnt >= MC_AB_OVER_THRESH)
				w->st.e_cpu++;
		} else if (w->high_rx_streak >= MC_K_BUSY) {
			__atomic_store_n(&w->load_state, MC_LOAD_BUSY, __ATOMIC_RELEASE);
			if (unlikely(__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) & my_bit))
				__atomic_fetch_and(&mp->idle_worker_mask, ~my_bit, __ATOMIC_RELEASE);
		}
	} else if (ab_cnt <= MC_AB_LOW_THRESH) {
		w->low_rx_streak++;
		w->high_rx_streak = 0;
		if (w->low_rx_streak >= MC_K_COOL) {
			__atomic_store_n(&w->load_state, MC_LOAD_LIGHT, __ATOMIC_RELEASE);
			if (!draining &&
			    unlikely(!(__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) & my_bit)))
				__atomic_fetch_or(&mp->idle_worker_mask, my_bit, __ATOMIC_RELEASE);
		}
	}

	/* Publish hot UDP 5-tuple candidate when OVERLOADED and share in [20%, 85%] */
	if (unlikely(w->tracker.total >= MC_TRACKER_WINDOW_PKTS)) {
		uint32_t total = w->tracker.total;
		uint32_t best_cnt = 0;
		struct mc_flow_key best_key = {0};

		for (int i = 0; i < MC_TRACKER_SLOTS; i++) {
			if (w->tracker.entries[i].count > best_cnt) {
				best_cnt = w->tracker.entries[i].count;
				best_key = w->tracker.entries[i].key;
			}
		}
		w->tracker.total = 0;
		memset(w->tracker.entries, 0, sizeof(w->tracker.entries));

		if (!draining && mc_has_hotflow_steer &&
		    w->load_state == MC_LOAD_OVERLOADED && total > 0) {
			uint32_t share_pct = (best_cnt * 100U) / total;
			if (share_pct >= MC_HF_MIN_SHARE_PCT &&
			    share_pct <= MC_HF_MAX_SHARE_PCT &&
			    now_tsc - w->hot_flow.last_pub_tsc >=
				    MC_HF_PUBLISH_INTV_US * cycles_per_us &&
			    __atomic_load_n(&w->hot_flow.state, __ATOMIC_ACQUIRE) == MC_HF_EMPTY) {
				w->hot_flow.key = best_key;
				w->hot_flow.last_pub_tsc = now_tsc;
				__atomic_store_n(&w->hot_flow.state, MC_HF_READY, __ATOMIC_RELEASE);
			}
		}
	}

	/* Phase 3: Idle steal from up to min(4, m-1) clockwise neighbors */
	if (!draining && nb_rx == 0 && pulled == 0 &&
	    __atomic_load_n(&ab->count, __ATOMIC_ACQUIRE) == 0) {
		if (unlikely(!(__atomic_load_n(&mp->idle_worker_mask, __ATOMIC_RELAXED) & my_bit)))
			__atomic_fetch_or(&mp->idle_worker_mask, my_bit, __ATOMIC_RELEASE);
		uint32_t midx = __atomic_load_n(&mp->member_snap_idx, __ATOMIC_ACQUIRE) & 1U;
		const struct mc_member_snap *ms = &mp->member_snap[midx];
		uint16_t m = ms->nr_members;

		if (m > 1) {
			uint16_t start = 0;
			bool found_last = false;
			for (uint16_t i = 0; i < m; i++) {
				if (ms->members[i] == w->last_stolen_from &&
				    ms->members[i] != w->id) {
					start = i;
					found_last = true;
					break;
				}
				if (ms->members[i] == w->id)
					start = (uint16_t)((i + 1U) % m);
			}
			(void)found_last;

			uint16_t scanned = 0;
			uint16_t max_scan = MIN((uint16_t)MC_MAX_SCAN_NEIGHBORS, (uint16_t)(m - 1U));
			bool hf_claimed = false;
			for (uint16_t off = 0; off < m && scanned < max_scan; off++) {
				uint16_t rid = ms->members[(start + off) % m];
				if (rid == w->id)
					continue;
				scanned++;

				struct mc_worker *r = &mc_workers[rid];
				int r_state = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE);
				int r_load = __atomic_load_n(&r->load_state, __ATOMIC_ACQUIRE);
				bool r_draining = (r_state == MC_W_DRAINING);

				if (!r_draining && r_load == MC_LOAD_LIGHT)
					continue;

				if (!hf_claimed && !r_draining && r_load == MC_LOAD_OVERLOADED &&
				    mc_has_hotflow_steer) {
					int exp = MC_HF_READY;
					if (__atomic_compare_exchange_n(&r->hot_flow.state, &exp,
									MC_HF_CLAIMED, false,
									__ATOMIC_ACQ_REL,
									__ATOMIC_RELAXED)) {
						struct mc_flow_key key = r->hot_flow.key;
						uint32_t epoch = __atomic_load_n(&mp->reconf_epoch,
										 __ATOMIC_ACQUIRE);
						mc_enqueue_hotflow(w, r, p, &key, epoch);
						hf_claimed = true;
					}
				}

				struct mc_active_buffer *ab_r = &mp->active_buffers[rid];
				uint32_t min_cnt = r_draining ? 1U : 2U;
				uint32_t take = 0;

				if (__atomic_load_n(&ab_r->count, __ATOMIC_RELAXED) >= min_cnt &&
				    spin_try_lock(&ab_r->lock)) {
					uint32_t cnt = ab_r->count;
					if (cnt >= min_cnt) {
						take = r_draining ? cnt : (cnt >> 1);
						if (take > MC_STEAL_MAX_BATCH)
							take = MC_STEAL_MAX_BATCH;
						/* Add-before-subtract inflight transfer */
						__atomic_fetch_add(&w->inflight_mbufs, take,
								   __ATOMIC_ACQ_REL);
						for (uint32_t i = 0; i < take; i++) {
							uint32_t idx = ab_r->head & MC_ACTIVE_BUF_MASK;
							batch[i] = ab_r->slots[idx];
							ab_r->slots[idx].mbuf = NULL;
							ab_r->head++;
						}
						ab_r->count -= take;
						__atomic_fetch_sub(&r->inflight_mbufs, take,
								   __ATOMIC_RELEASE);
					}
					spin_unlock(&ab_r->lock);
				}

				if (take > 0) {
					work = true;
					w->last_stolen_from = rid;
					w->st.steal_ok++;
					w->st.steal_pkts += take;
					mc_deliver_batch(w, p, mp, batch, take);
					break;
				}
			}
		}
	}

	/* Phase 4: reclaim TX completions, amortized txcmdq[w] sweep, poll owned txpktq */
	mc_tx_reclaim_hw(w);
	if (unlikely(w->compl_head != w->compl_tail))
		work |= mc_drain_compl_ovf(w, IOKERNEL_OVERFLOW_BATCH_DRAIN);
	if (unlikely(draining || !work || (w->st.loops & 7U) == 0 ||
		     mp->rx_slots[w->id].free_top < (IOK_MC_RX_SLOTS_PER_WORKER * 3U) / 4U))
		work |= mc_drain_txcmdq_proc(w, p, mp);
	if (unlikely(draining || !work || w->n_pending_tx > 0 || (w->st.loops & 3U) == 0))
		work |= mc_tx_poll_proc(w, p, mp,
					draining || __atomic_load_n(&w->tx_stop, __ATOMIC_ACQUIRE));
	if (unlikely(w->n_pending_tx > 0))
		work |= mc_tx_flush(w);

	/* Track drain quiescence */
	if (unlikely(draining)) {
		bool tx_done = (w->n_pending_tx == 0) &&
			       (w->compl_head == w->compl_tail) &&
			       (__atomic_load_n(&w->inflight_tx, __ATOMIC_ACQUIRE) == 0) &&
			       mc_all_tx_released(p, mp, w->id);
		if (tx_done && !w->tx_drained)
			__atomic_store_n(&w->tx_drained, true, __ATOMIC_RELEASE);

		if (__atomic_load_n(&w->reconf_cut_done, __ATOMIC_ACQUIRE)) {
			bool empty = (nb_rx == 0) &&
				     (__atomic_load_n(&w->inject_q.count, __ATOMIC_ACQUIRE) == 0) &&
				     (__atomic_load_n(&ab->count, __ATOMIC_ACQUIRE) == 0) &&
				     (__atomic_load_n(&w->inflight_mbufs, __ATOMIC_ACQUIRE) == 0);
			if (!empty) {
				w->quiet_since_tsc = 0;
			} else if (w->quiet_since_tsc == 0) {
				w->quiet_since_tsc = now_tsc;
			} else if (now_tsc - w->quiet_since_tsc >= MC_T_QUIET_US * cycles_per_us) {
				__atomic_store_n(&w->rx_quiet, true, __ATOMIC_RELEASE);
			}
		}
	}

	return work;
}

static void mc_worker_park(struct mc_worker *w)
{
	__atomic_store_n(&w->ready_ack, false, __ATOMIC_RELEASE);
	__atomic_store_n(&w->parked_ack, true, __ATOMIC_RELEASE);

	pthread_mutex_lock(&w->park_mu);
	while (!w->wake_flag && !w->stop_flag)
		pthread_cond_wait(&w->park_cv, &w->park_mu);
	w->wake_flag = false;
	bool stopping = w->stop_flag;
	pthread_mutex_unlock(&w->park_mu);

	if (stopping)
		return;

	__atomic_store_n(&w->parked_ack, false, __ATOMIC_RELEASE);

	unsigned int core = __atomic_load_n(&w->core, __ATOMIC_ACQUIRE);
	if (core < NCPU) {
		cpu_set_t cpuset;
		CPU_ZERO(&cpuset);
		CPU_SET(core, &cpuset);
		if (sched_setaffinity(w->tid, sizeof(cpuset), &cpuset) < 0)
			log_warn("mc: w%u failed to pin to core %u (err=%d)", w->id, core, errno);
	}

	w->reconf_cut_done = false;
	w->tx_stop = false;
	w->tx_drained = false;
	w->rx_quiet = false;
	w->force_drop = false;
	w->force_done = false;
	w->quiet_since_tsc = 0;
	w->high_rx_streak = 0;
	w->low_rx_streak = 0;
	w->last_stolen_from = w->id;
	w->tracker.total = 0;
	memset(w->tracker.entries, 0, sizeof(w->tracker.entries));
	__atomic_store_n(&w->load_state, MC_LOAD_LIGHT, __ATOMIC_RELEASE);
	__atomic_store_n(&w->hot_flow.state, MC_HF_EMPTY, __ATOMIC_RELEASE);
	__atomic_store_n(&w->ready_ack, true, __ATOMIC_RELEASE);

	while (__atomic_load_n(&w->state, __ATOMIC_ACQUIRE) == MC_W_STARTING &&
	       !__atomic_load_n(&w->stop_flag, __ATOMIC_RELAXED))
		cpu_relax();
}

static void *mc_worker_main(void *arg)
{
	struct mc_worker *w = (struct mc_worker *)arg;
	char tname[16];

	w->tid = (pid_t)syscall(SYS_gettid);
	snprintf(tname, sizeof(tname), "iok-mc-%u", w->id);
	pthread_setname_np(pthread_self(), tname);

	if (rte_thread_register() < 0)
		log_warn("mc: w%u rte_thread_register() failed: %s",
			 w->id, rte_strerror(rte_errno));

	for (;;) {
		int st = __atomic_load_n(&w->state, __ATOMIC_ACQUIRE);
		if (unlikely(__atomic_load_n(&w->stop_flag, __ATOMIC_RELAXED)))
			break;
		if (unlikely(st == MC_W_PARKED)) {
			mc_worker_park(w);
			continue;
		}
		if (unlikely(st == MC_W_STARTING)) {
			cpu_relax();
			continue;
		}

		uint64_t t0 = rdtsc();
		bool work;
		if (st == MC_W_ACTIVE_SHARED)
			work = mc_step_shared(w);
		else
			work = mc_step_dedicated(w, st == MC_W_DRAINING);
		uint64_t dt = rdtsc() - t0;

		w->st.total_cycles += dt;
		if (work)
			w->st.busy_cycles += dt;
		w->st.loops++;
		__atomic_store_n(&w->loop_gen, w->loop_gen + 1ULL, __ATOMIC_RELEASE);
	}

	rte_thread_unregister();
	return NULL;
}

/* ---------------- DPDK rte_flow helpers (control_thread / init) ---------------- */

static struct rte_flow *mc_flow_create_proc_rule(uint32_t dst_ip, uint64_t mask,
						 uint16_t prio, struct rte_flow_error *err)
{
	struct rte_flow_attr attr = {
		.group = 0,
		.priority = prio,
		.ingress = 1,
	};
	struct rte_flow_item_ipv4 ip_spec = {
		.hdr = { .dst_addr = rte_cpu_to_be_32(dst_ip) },
	};
	struct rte_flow_item_ipv4 ip_mask = {
		.hdr = { .dst_addr = UINT32_MAX },
	};
	struct rte_flow_item pattern[3] = {
		{ .type = RTE_FLOW_ITEM_TYPE_ETH },
		{ .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &ip_spec, .mask = &ip_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	uint16_t queues[IOK_MC_MAX_WORKERS];
	uint16_t nq = mc_mask_to_queues(mask, queues);
	struct rte_flow_action_queue q_act;
	struct rte_flow_action_rss rss_act;
	struct rte_flow_action actions[2] = { {0}, { .type = RTE_FLOW_ACTION_TYPE_END } };

	if (nq == 0)
		return NULL;
	if (nq == 1) {
		q_act.index = queues[0];
		actions[0].type = RTE_FLOW_ACTION_TYPE_QUEUE;
		actions[0].conf = &q_act;
	} else {
		memset(&rss_act, 0, sizeof(rss_act));
		rss_act.func = RTE_ETH_HASH_FUNCTION_DEFAULT;
		rss_act.level = 0;
		rss_act.types = mc_rss_hf;
		if (mc_rss_use_key && iok_info->rss_key_len > 0) {
			rss_act.key_len = iok_info->rss_key_len;
			rss_act.key = iok_info->rss_key;
		}
		rss_act.queue_num = nq;
		rss_act.queue = queues;
		actions[0].type = RTE_FLOW_ACTION_TYPE_RSS;
		actions[0].conf = &rss_act;
	}

	if (rte_flow_validate(dp.port, &attr, pattern, actions, err) != 0)
		return NULL;
	return rte_flow_create(dp.port, &attr, pattern, actions, err);
}

static struct rte_flow *mc_flow_create_hot_rule(const struct mc_flow_key *key,
						uint16_t dst_rxq,
						struct rte_flow_error *err)
{
	struct rte_flow_attr attr = {
		.group = 0,
		.priority = MC_FLOW_PRIO_HOT,
		.ingress = 1,
	};
	struct rte_flow_item_ipv4 ip_spec = {
		.hdr = {
			.src_addr = rte_cpu_to_be_32(key->src_ip),
			.dst_addr = rte_cpu_to_be_32(key->dst_ip),
			.next_proto_id = IPPROTO_UDP,
		},
	};
	struct rte_flow_item_ipv4 ip_mask = {
		.hdr = {
			.src_addr = UINT32_MAX,
			.dst_addr = UINT32_MAX,
			.next_proto_id = UINT8_MAX,
		},
	};
	struct rte_flow_item_udp udp_spec = {
		.hdr = {
			.src_port = rte_cpu_to_be_16(key->src_port),
			.dst_port = rte_cpu_to_be_16(key->dst_port),
		},
	};
	struct rte_flow_item_udp udp_mask = {
		.hdr = {
			.src_port = UINT16_MAX,
			.dst_port = UINT16_MAX,
		},
	};
	struct rte_flow_item pattern[4] = {
		{ .type = RTE_FLOW_ITEM_TYPE_ETH },
		{ .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &ip_spec, .mask = &ip_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_UDP, .spec = &udp_spec, .mask = &udp_mask },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action_queue q_act = { .index = dst_rxq };
	struct rte_flow_action actions[2] = {
		{ .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &q_act },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};

	if (rte_flow_validate(dp.port, &attr, pattern, actions, err) != 0)
		return NULL;
	return rte_flow_create(dp.port, &attr, pattern, actions, err);
}

static void mc_control_clear_hotflows(struct proc *p, uint16_t only_queue)
{
	struct mc_proc *mp = p->mc;
	struct rte_flow_error err;

	if (!mp)
		return;
	for (int i = 0; i < MC_MAX_HOT_FLOWS_PER_PROC; i++) {
		struct mc_hot_flow_entry *e = &mp->hot_flows[i];
		if (!e->active)
			continue;
		if (only_queue != UINT16_MAX && e->dst_rxq != only_queue)
			continue;
		if (e->flow) {
			rte_flow_destroy(dp.port, e->flow, &err);
			e->flow = NULL;
		}
		if (e->dst_rxq < IOK_MC_MAX_WORKERS && mp->nr_hot_flows_per_w[e->dst_rxq] > 0)
			mp->nr_hot_flows_per_w[e->dst_rxq]--;
		e->active = false;
	}
}

void mc_control_handle_reconf(struct mc_reconf_req *req)
{
	struct proc *p = req->p;
	struct rte_flow_error err = {0};
	bool sw_only = !mc_has_subset_rss &&
		       cfg.allow_loopback && dataplane_mode == IOK_NET_MODE_DPDK_TAP;

	req->status = 0;
	if (!p || !p->mc) {
		req->status = -EINVAL;
		goto reply;
	}

	if (sw_only)
		goto done_ok;

	switch (req->op) {
	case MC_RECONF_PROMOTE_PROC:
	case MC_RECONF_UPDATE_PROC_RSS:
	case MC_RECONF_RESTORE_PROC_RSS: {
		if (!mc_has_subset_rss) {
			req->status = -ENOTSUP;
			break;
		}
		if (req->drop_queue != UINT16_MAX)
			mc_control_clear_hotflows(p, req->drop_queue);
		uint16_t new_prio = (p->mc->flow_prio == MC_FLOW_PRIO_PROC_A)
					? MC_FLOW_PRIO_PROC_B
					: MC_FLOW_PRIO_PROC_A;
		struct rte_flow *nf = mc_flow_create_proc_rule(p->ip_addr, req->mask,
							       new_prio, &err);
		if (!nf && p->flow) {
			log_warn("mc: make-before-break flow failed (%s), retrying replace",
				 err.message ? err.message : "unknown");
			rte_flow_destroy(dp.port, p->flow, &err);
			p->flow = NULL;
			nf = mc_flow_create_proc_rule(p->ip_addr, req->mask, new_prio, &err);
		}
		if (!nf) {
			log_warn("mc: failed to install proc flow op=%d mask=0x%lx: %s",
				 req->op, req->mask, err.message ? err.message : "unknown");
			req->status = -EIO;
			break;
		}
		if (p->flow)
			rte_flow_destroy(dp.port, p->flow, &err);
		p->flow = nf;
		p->mc->flow_prio = new_prio;
		break;
	}
	case MC_RECONF_DEMOTE_PROC:
		mc_control_clear_hotflows(p, UINT16_MAX);
		if (p->flow) {
			rte_flow_destroy(dp.port, p->flow, &err);
			p->flow = NULL;
		}
		break;
	default:
		req->status = -EINVAL;
		break;
	}

done_ok:
	if (req->status == 0)
		mc_stat_reconf_ok++;
	else
		mc_stat_reconf_fail++;

reply:
	control_send_dataplane(DATAPLANE_MC_RECONF_DONE, (unsigned long)req);
}

static void mc_control_place_hotflow(struct proc *p, struct mc_proc *mp,
				     uint16_t src_w, const struct mc_flow_key *key,
				     uint32_t epoch, uint64_t now_tsc,
				     uint64_t cooldown_cyc, uint64_t settle_cyc)
{
	if (!mc_has_hotflow_steer || !p || !mp || p->kill ||
	    __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE) ||
	    src_w == 0 || src_w >= mc_max_workers ||
	    __atomic_load_n(&mp->reconf_epoch, __ATOMIC_ACQUIRE) != epoch ||
	    __atomic_load_n(&mp->io_mode, __ATOMIC_ACQUIRE) != MC_MODE_DEDICATED) {
		mc_stat_hf_rejected++;
		return;
	}

	uint64_t rss_mask = __atomic_load_n(&mp->rss_mask, __ATOMIC_ACQUIRE);
	if (!(rss_mask & (1ULL << src_w))) {
		mc_stat_hf_rejected++;
		return;
	}

	/* Wait for previous hardware rule to settle into per-worker HW RX EWMA */
	if (mp->last_hf_reconf_tsc != 0 &&
	    now_tsc - mp->last_hf_reconf_tsc < settle_cyc) {
		mc_stat_hf_rejected++;
		return;
	}

	uint32_t src_rx = __atomic_load_n(&mc_workers[src_w].ewma_rx_q8, __ATOMIC_ACQUIRE);
	if (src_rx < (32U << 8)) {
		mc_stat_hf_rejected++;
		return;
	}

	/* Globally select the least-loaded dedicated worker by own HW RX rate
	 * (unpolluted by stealing), tie-breaking within 5% by fewer pinned hot flows. */
	uint16_t best_dst = UINT16_MAX;
	uint32_t best_rx = UINT32_MAX;
	uint16_t best_hf = UINT16_MAX;
	for (uint16_t cand = 1; cand < mc_max_workers; cand++) {
		if (cand == src_w || !(rss_mask & (1ULL << cand)))
			continue;
		if (__atomic_load_n(&mc_workers[cand].state, __ATOMIC_ACQUIRE) !=
		    MC_W_ACTIVE_DEDICATED)
			continue;
		uint32_t cand_rx = __atomic_load_n(&mc_workers[cand].ewma_rx_q8, __ATOMIC_ACQUIRE);
		uint16_t cand_hf = mp->nr_hot_flows_per_w[cand];
		bool better = false;
		if (best_dst == UINT16_MAX) {
			better = true;
		} else if ((uint64_t)cand_rx * 100ULL < (uint64_t)best_rx * 95ULL) {
			better = true;
		} else if ((uint64_t)cand_rx * 100ULL <= (uint64_t)best_rx * 105ULL &&
			   cand_hf < best_hf) {
			better = true;
		}
		if (better) {
			best_dst = cand;
			best_rx = cand_rx;
			best_hf = cand_hf;
		}
	}

	/* Require a clear (>=20%) hardware RX rate imbalance before steering */
	if (best_dst == UINT16_MAX ||
	    (uint64_t)best_rx * 100ULL >= (uint64_t)src_rx * 80ULL) {
		mc_stat_hf_rejected++;
		return;
	}

	int match_idx = -1;
	int free_idx = -1;
	for (int i = 0; i < MC_MAX_HOT_FLOWS_PER_PROC; i++) {
		if (mp->hot_flows[i].active) {
			if (mc_flow_eq(&mp->hot_flows[i].key, key)) {
				match_idx = i;
				break;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	struct rte_flow_error err = {0};
	if (match_idx >= 0) {
		struct mc_hot_flow_entry *e = &mp->hot_flows[match_idx];
		e->last_seen_tsc = now_tsc;
		if (e->dst_rxq == best_dst ||
		    now_tsc - e->last_move_tsc < cooldown_cyc) {
			mc_stat_hf_rejected++;
			return;
		}
		if (e->flow) {
			rte_flow_destroy(dp.port, e->flow, &err);
			e->flow = NULL;
		}
		if (e->dst_rxq < IOK_MC_MAX_WORKERS && mp->nr_hot_flows_per_w[e->dst_rxq] > 0)
			mp->nr_hot_flows_per_w[e->dst_rxq]--;
		e->flow = mc_flow_create_hot_rule(key, best_dst, &err);
		if (e->flow) {
			e->dst_rxq = best_dst;
			e->last_move_tsc = now_tsc;
			mp->last_hf_reconf_tsc = now_tsc;
			mp->nr_hot_flows_per_w[best_dst]++;
			mc_stat_hf_moved++;
		} else {
			e->active = false;
			mc_stat_hf_rejected++;
		}
	} else if (free_idx >= 0) {
		struct mc_hot_flow_entry *e = &mp->hot_flows[free_idx];
		e->flow = mc_flow_create_hot_rule(key, best_dst, &err);
		if (e->flow) {
			e->active = true;
			e->key = *key;
			e->dst_rxq = best_dst;
			e->last_move_tsc = now_tsc;
			e->last_seen_tsc = now_tsc;
			mp->last_hf_reconf_tsc = now_tsc;
			mp->nr_hot_flows_per_w[best_dst]++;
			mc_stat_hf_installed++;
		} else {
			log_debug_ratelimited("mc: hotflow rule create failed: %s",
					      err.message ? err.message : "unknown");
			mc_stat_hf_rejected++;
		}
	} else {
		mc_stat_hf_rejected++;
	}
}

void mc_control_drain_hotflows(void)
{
	uint64_t now_tsc = rdtsc();
	uint64_t cooldown_cyc = MC_HF_COOLDOWN_US * cycles_per_us;
	uint64_t settle_cyc = MC_HF_SETTLE_US * cycles_per_us;

	/* 1. Drain Phase-3 idle-neighbor requests using centralized target selection */
	for (uint16_t wid = 0; wid < mc_max_workers; wid++) {
		struct mc_worker *w = &mc_workers[wid];
		for (;;) {
			uint32_t head = w->hotflow_q.head;
			uint32_t tail = __atomic_load_n(&w->hotflow_q.tail, __ATOMIC_ACQUIRE);
			if (head == tail)
				break;
			struct mc_hotflow_req req = w->hotflow_q.items[head & MC_HOTFLOW_Q_MASK];
			__atomic_store_n(&w->hotflow_q.head, head + 1U, __ATOMIC_RELEASE);

			struct proc *p = req.p;
			struct mc_proc *mp = p ? p->mc : NULL;
			mc_control_place_hotflow(p, mp, req.src_w, &req.key, req.epoch,
						 now_tsc, cooldown_cyc, settle_cyc);
			if (req.src_w < mc_max_workers)
				__atomic_store_n(&mc_workers[req.src_w].hot_flow.state,
						 MC_HF_EMPTY, __ATOMIC_RELEASE);
			if (p)
				proc_put(p);
		}
	}

	/* 2. Proactively claim the heaviest READY publisher per imbalanced proc
	 *    (handles skewed cases like 3:3:1:1 where lighter workers stay busy). */
	if (!mc_has_hotflow_steer)
		return;
	for (uint16_t i = 0; i < mc_ctl_nr_procs; i++) {
		struct proc *p = mc_ctl_procs[i];
		struct mc_proc *mp = p ? p->mc : NULL;
		if (!mp || p->kill ||
		    __atomic_load_n(&mp->detaching, __ATOMIC_ACQUIRE) ||
		    __atomic_load_n(&mp->io_mode, __ATOMIC_ACQUIRE) != MC_MODE_DEDICATED)
			continue;
		if (mp->last_hf_reconf_tsc != 0 &&
		    now_tsc - mp->last_hf_reconf_tsc < settle_cyc)
			continue;

		uint64_t rss_mask = __atomic_load_n(&mp->rss_mask, __ATOMIC_ACQUIRE);
		uint16_t best_src = UINT16_MAX;
		uint32_t best_src_rx = 0;
		for (uint16_t wid = 1; wid < mc_max_workers; wid++) {
			if (!(rss_mask & (1ULL << wid)))
				continue;
			struct mc_worker *r = &mc_workers[wid];
			if (__atomic_load_n(&r->state, __ATOMIC_ACQUIRE) != MC_W_ACTIVE_DEDICATED)
				continue;
			if (__atomic_load_n(&r->hot_flow.state, __ATOMIC_ACQUIRE) != MC_HF_READY)
				continue;
			uint32_t rx = __atomic_load_n(&r->ewma_rx_q8, __ATOMIC_ACQUIRE);
			if (best_src == UINT16_MAX || rx > best_src_rx) {
				best_src = wid;
				best_src_rx = rx;
			}
		}
		if (best_src == UINT16_MAX)
			continue;

		struct mc_worker *r = &mc_workers[best_src];
		int exp = MC_HF_READY;
		if (__atomic_compare_exchange_n(&r->hot_flow.state, &exp, MC_HF_CLAIMED,
						false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			struct mc_flow_key key = r->hot_flow.key;
			uint32_t epoch = __atomic_load_n(&mp->reconf_epoch, __ATOMIC_ACQUIRE);
			mc_control_place_hotflow(p, mp, best_src, &key, epoch,
						 now_tsc, cooldown_cyc, settle_cyc);
			__atomic_store_n(&r->hot_flow.state, MC_HF_EMPTY, __ATOMIC_RELEASE);
		}
	}
}

void mc_control_age_hotflows(void)
{
	uint64_t now_tsc = rdtsc();
	uint64_t ttl_cyc = MC_HF_TTL_US * cycles_per_us;
	struct rte_flow_error err;

	for (uint16_t i = 0; i < mc_ctl_nr_procs; i++) {
		struct proc *p = mc_ctl_procs[i];
		struct mc_proc *mp = p ? p->mc : NULL;
		if (!mp)
			continue;
		bool ded = (__atomic_load_n(&mp->io_mode, __ATOMIC_ACQUIRE) == MC_MODE_DEDICATED);
		for (int j = 0; j < MC_MAX_HOT_FLOWS_PER_PROC; j++) {
			struct mc_hot_flow_entry *e = &mp->hot_flows[j];
			if (!e->active)
				continue;
			/* Keep pinned rule alive while destination worker is actively receiving traffic */
			if (ded && e->dst_rxq < mc_max_workers &&
			    __atomic_load_n(&mc_workers[e->dst_rxq].ewma_rx_q8,
					    __ATOMIC_RELAXED) >= (16U << 8)) {
				e->last_seen_tsc = now_tsc;
				continue;
			}
			if (now_tsc - e->last_seen_tsc >= ttl_cyc) {
				if (e->flow) {
					rte_flow_destroy(dp.port, e->flow, &err);
					e->flow = NULL;
				}
				if (e->dst_rxq < IOK_MC_MAX_WORKERS &&
				    mp->nr_hot_flows_per_w[e->dst_rxq] > 0)
					mp->nr_hot_flows_per_w[e->dst_rxq]--;
				e->active = false;
				mc_stat_hf_aged++;
			}
		}
	}
}

/* ---------------- Init & container lifecycle ---------------- */

void mc_select_worker_count(uint16_t max_rx_q, uint16_t max_tx_q, bool is_tap)
{
	uint16_t hw_cap = MIN(max_rx_q, max_tx_q);
	uint16_t want = cfg.mc_max_workers;

	if (hw_cap == 0)
		hw_cap = 1;
	if (want == 0)
		want = is_tap ? 1 : IOK_MC_MAX_WORKERS;
	want = MIN(want, (uint16_t)IOK_MC_MAX_WORKERS);
	want = MIN(want, hw_cap);
	if (want < 1)
		want = 1;
	mc_max_workers = want;
	log_info("mc: selected mc_max_workers=%u (hw_rx=%u hw_tx=%u requested=%u tap=%d)",
		 mc_max_workers, max_rx_q, max_tx_q, cfg.mc_max_workers, is_tap);
}

int mc_flow_probe_and_init_reta(uint16_t reta_size, uint64_t rss_offloads)
{
	mc_reta_size = reta_size;
	mc_rss_hf = rss_offloads & RTE_ETH_RSS_NONFRAG_IPV4_UDP;
	if (mc_rss_hf == 0)
		mc_rss_hf = rss_offloads & RTE_ETH_RSS_IPV4;

	/* Route 100% of default RSS RETA entries to shared queue 0 (W0). */
	if (mc_reta_size > 0 && mc_max_workers > 1) {
		uint16_t n_groups = (uint16_t)((mc_reta_size + RTE_ETH_RETA_GROUP_SIZE - 1U) /
					       RTE_ETH_RETA_GROUP_SIZE);
		struct rte_eth_rss_reta_entry64 *conf = calloc(n_groups, sizeof(*conf));
		if (!conf)
			return -ENOMEM;
		for (uint16_t g = 0; g < n_groups; g++) {
			uint16_t rem = mc_reta_size - g * RTE_ETH_RETA_GROUP_SIZE;
			conf[g].mask = (rem >= RTE_ETH_RETA_GROUP_SIZE)
					   ? UINT64_MAX
					   : ((1ULL << rem) - 1ULL);
			for (int i = 0; i < RTE_ETH_RETA_GROUP_SIZE; i++)
				conf[g].reta[i] = 0;
		}
		int ret = rte_eth_dev_rss_reta_update(dp.port, conf, mc_reta_size);
		free(conf);
		if (ret != 0)
			log_warn("mc: rte_eth_dev_rss_reta_update(size=%u -> q0) failed: %d",
				 mc_reta_size, ret);
		else
			log_info("mc: initialized RSS RETA (size=%u) -> queue 0", mc_reta_size);
	}

	mc_has_subset_rss = false;
	mc_has_hotflow_steer = false;

	if (mc_max_workers > 1 && dataplane_mode != IOK_NET_MODE_DPDK_TAP) {
		struct rte_flow_error err = {0};
		uint32_t probe_ip = 0x0afffffeU; /* 10.255.255.254 */
		uint64_t probe_mask = (mc_max_workers >= 3) ? 0x6ULL : 0x2ULL;
		struct rte_flow *f;

		mc_rss_use_key = false;
		f = mc_flow_create_proc_rule(probe_ip, probe_mask, MC_FLOW_PRIO_PROC_A, &err);
		if (!f && iok_info->rss_key_len > 0) {
			mc_rss_use_key = true;
			f = mc_flow_create_proc_rule(probe_ip, probe_mask, MC_FLOW_PRIO_PROC_A, &err);
		}
		if (!f && (mc_rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_UDP)) {
			uint64_t saved = mc_rss_hf;
			mc_rss_hf = RTE_ETH_RSS_NONFRAG_IPV4_UDP;
			mc_rss_use_key = false;
			f = mc_flow_create_proc_rule(probe_ip, probe_mask, MC_FLOW_PRIO_PROC_A, &err);
			if (!f)
				mc_rss_hf = saved;
		}
		if (f) {
			rte_flow_destroy(dp.port, f, &err);
			mc_has_subset_rss = true;
		} else {
			log_warn("mc: subset RSS rte_flow probe failed: %s",
				 err.message ? err.message : "unknown");
		}

		struct mc_flow_key hk = {
			.src_ip = 0x0afffffdU,
			.dst_ip = probe_ip,
			.src_port = 12345,
			.dst_port = 54321,
		};
		memset(&err, 0, sizeof(err));
		f = mc_flow_create_hot_rule(&hk, 1, &err);
		if (f) {
			rte_flow_destroy(dp.port, f, &err);
			mc_has_hotflow_steer = true;
		} else {
			log_warn("mc: hot-flow 5-tuple rte_flow probe failed: %s",
				 err.message ? err.message : "unknown");
		}
	}

	log_info("mc: flow capabilities: subset_rss=%d hotflow_steer=%d rss_hf=0x%lx "
		 "rss_use_key=%d loopback_sw_steer=%d",
		 mc_has_subset_rss, mc_has_hotflow_steer, mc_rss_hf, mc_rss_use_key,
		 !mc_has_subset_rss && mc_can_steer());
	return 0;
}

static void mc_start_worker(struct mc_worker *w, unsigned int core, bool dedicated,
			    struct proc *owner_proc)
{
	w->core = core;
	w->target_is_dedicated = dedicated;
	w->owner_proc = owner_proc ? proc_get(owner_proc) : NULL;
	w->ready_ack = false;
	__atomic_store_n(&w->state, MC_W_STARTING, __ATOMIC_RELEASE);

	pthread_mutex_lock(&w->park_mu);
	w->wake_flag = true;
	pthread_cond_signal(&w->park_cv);
	pthread_mutex_unlock(&w->park_mu);
}

static void mc_begin_drain_worker(struct mc_worker *w, uint64_t now_tsc)
{
	if (w->state != MC_W_ACTIVE_DEDICATED)
		return;
	w->drain_start_tsc = now_tsc;
	w->quiet_since_tsc = 0;
	w->tx_drained = false;
	w->rx_quiet = false;
	w->force_drop = false;
	w->force_done = false;
	__atomic_store_n(&w->tx_stop, true, __ATOMIC_RELEASE);
	__atomic_store_n(&w->reconf_cut_done, true, __ATOMIC_RELEASE);
	__atomic_store_n(&w->state, MC_W_DRAINING, __ATOMIC_RELEASE);
}

int mc_init(void)
{
	unsigned int w0_core;
	int ret;

	mc_init_l3_topology();
	int sock_id = rte_socket_id();
	iok_info->mc_numa_node = (sock_id >= 0) ? sock_id : 0;
	if (cfg.vfio_directpath) {
		iok_info->mc_max_workers = 1;
		iok_info->mc_copy_forward = false;
		return 0;
	}

	iok_info->mc_max_workers = mc_max_workers;
	iok_info->mc_copy_forward = true;

	for (uint16_t i = 0; i < mc_max_workers; i++) {
		struct mc_worker *w = &mc_workers[i];
		char pool_name[32];

		memset(w, 0, sizeof(*w));
		w->id = i;
		w->state = MC_W_PARKED;
		w->core = NCPU;
		w->last_stolen_from = i;
		spin_lock_init(&w->inject_q.lock);
		pthread_mutex_init(&w->park_mu, NULL);
		pthread_cond_init(&w->park_cv, NULL);

		snprintf(pool_name, sizeof(pool_name), "MC_TX_POOL_%u", i);
		w->tx_mbuf_pool = tx_create_completion_pool_named(pool_name);
		if (!w->tx_mbuf_pool) {
			log_err("mc: failed to create %s", pool_name);
			return -ENOMEM;
		}
		w->compl_ovf = calloc(MC_COMPL_OVF_SIZE, sizeof(*w->compl_ovf));
		if (!w->compl_ovf)
			return -ENOMEM;
		w->compl_mask = MC_COMPL_OVF_MASK;

		ret = pthread_create(&w->pthread, NULL, mc_worker_main, w);
		if (ret != 0) {
			log_err("mc: pthread_create for w%u failed: %d", i, ret);
			return -ret;
		}
		while (!__atomic_load_n(&w->parked_ack, __ATOMIC_ACQUIRE))
			cpu_relax();
	}

	ret = sched_acquire_worker_core(false, &w0_core);
	if (ret != 0) {
		log_err("mc: failed to acquire core for shared worker W0 (ret=%d)", ret);
		return ret;
	}
	mc_start_worker(&mc_workers[0], w0_core, false, NULL);
	while (!__atomic_load_n(&mc_workers[0].ready_ack, __ATOMIC_ACQUIRE))
		cpu_relax();
	__atomic_store_n(&mc_workers[0].state, MC_W_ACTIVE_SHARED, __ATOMIC_RELEASE);

	mc_last_eval_tsc = rdtsc();
	log_info("mc: started shared worker W0 on core %u (%u total workers ready, "
		 "copy_forward=1, lc_w_min=%u, lc_w_max=%u)",
		 w0_core, mc_max_workers, cfg.mc_lc_w_min, cfg.mc_lc_w_max);
	return 0;
}

int mc_proc_init(struct proc *p)
{
	size_t need_bytes = (size_t)mc_max_workers * MC_WORKER_SLOT_BYTES;
	char *base;
	struct mc_proc *mp;

	if (cfg.vfio_directpath || p->has_directpath)
		return 0;

	if (p->mc_worker_slots != mc_max_workers || p->ingress_buf_len < need_bytes) {
		log_err("mc: client pid %d invalid ingress config (slots=%u want=%u len=%zu need=%zu)",
			p->pid, p->mc_worker_slots, mc_max_workers, p->ingress_buf_len, need_bytes);
		return -EINVAL;
	}
	base = shmptr_to_ptr(&p->region, p->ingress_buf_shm, need_bytes);
	if (!base) {
		log_err("mc: client pid %d ingress_buf outside shm region", p->pid);
		return -EINVAL;
	}

	size_t alloc_sz = sizeof(*mp) + (size_t)mc_max_workers * sizeof(struct mc_slot_pool);
	mp = aligned_alloc(CACHE_LINE_SIZE, align_up(alloc_sz, CACHE_LINE_SIZE));
	if (!mp)
		return -ENOMEM;
	memset(mp, 0, align_up(alloc_sz, CACHE_LINE_SIZE));

	mp->p = p;
	mp->w_slots = mc_max_workers;
	mp->is_lc = (p->sched_cfg.priority == SCHED_PRIO_LC);
	mp->io_mode = MC_MODE_SHARED;
	mp->rss_mask = 1ULL;
	mp->poll_mask = 1ULL;
	mp->pending_worker = UINT16_MAX;

	uint16_t max_ded = (mc_max_workers > 1) ? (uint16_t)(mc_max_workers - 1U) : 0;
	if (mp->is_lc && max_ded > 0) {
		mp->w_max = cfg.mc_lc_w_max ? MIN(cfg.mc_lc_w_max, max_ded) : max_ded;
		mp->w_min = MIN(cfg.mc_lc_w_min, mp->w_max);
	}

	if (mp->is_lc && mc_max_workers > 1) {
		size_t ab_sz = (size_t)mc_max_workers * sizeof(struct mc_active_buffer);
		mp->active_buffers = aligned_alloc(CACHE_LINE_SIZE, ab_sz);
		if (!mp->active_buffers) {
			free(mp);
			return -ENOMEM;
		}
		memset(mp->active_buffers, 0, ab_sz);
		for (uint16_t w = 0; w < mc_max_workers; w++)
			spin_lock_init(&mp->active_buffers[w].lock);
	}

	for (uint16_t k = 0; k < NCPU; k++) {
		mp->tx_owner[k].cur = MC_OWNER_NONE;
		mp->tx_owner[k].want = (k < p->thread_count) ? 0 : MC_OWNER_NONE;
	}

	for (uint16_t w = 0; w < mc_max_workers; w++) {
		struct mc_slot_pool *sp = &mp->rx_slots[w];
		sp->base_ptr = base + (size_t)w * MC_WORKER_SLOT_BYTES;
		sp->base_shm = (shmptr_t)w * MC_WORKER_SLOT_BYTES;
		sp->free_top = IOK_MC_RX_SLOTS_PER_WORKER;
		for (uint16_t i = 0; i < IOK_MC_RX_SLOTS_PER_WORKER; i++)
			sp->free_stack[i] = (uint16_t)(IOK_MC_RX_SLOTS_PER_WORKER - 1U - i);
	}

	p->mc = mp;
	if (p->runtime_info)
		__atomic_store_n(&p->runtime_info->rx_poll_worker_mask, 1ULL, __ATOMIC_RELEASE);

	if (mc_ctl_nr_procs < IOKERNEL_MAX_PROC)
		mc_ctl_procs[mc_ctl_nr_procs++] = p;
	return 0;
}

void mc_proc_destroy(struct proc *p)
{
	struct rte_flow_error err;

	if (!p || !p->mc)
		return;

	for (uint16_t i = 0; i < mc_ctl_nr_procs; i++) {
		if (mc_ctl_procs[i] == p) {
			mc_ctl_procs[i] = mc_ctl_procs[--mc_ctl_nr_procs];
			break;
		}
	}

	mc_control_clear_hotflows(p, UINT16_MAX);
	if (p->flow) {
		rte_flow_destroy(dp.port, p->flow, &err);
		p->flow = NULL;
	}

	free(p->mc->active_buffers);
	free(p->mc);
	p->mc = NULL;
}

/* ---------------- sched_dp_core lifecycle & elastic scheduler ---------------- */

void mc_update_proc_cores(struct proc *p)
{
	struct mc_proc *mp;
	uint32_t next;
	struct mc_active_snap *s;

	if (cfg.vfio_directpath || !p || !p->mc)
		return;
	mp = p->mc;
	next = (mp->core_snap_idx + 1U) & 1U;
	s = &mp->core_snap[next];
	s->active_count = p->active_thread_count;
	memset(s->active_map, 0, p->thread_count);
	for (uint16_t i = 0; i < p->active_thread_count; i++) {
		uint16_t tidx = (uint16_t)(p->active_threads[i] - p->threads);
		s->active_ids[i] = tidx;
		s->active_map[tidx] = 1;
	}
	memcpy(s->flow_tbl, p->flow_tbl, p->thread_count * sizeof(uint16_t));

	/* Build physical-core-first spread_tbl & spread_rank so fewer sockets
	 * (e.g. 2 SO_REUSEPORT sockets on 4 kthreads) map to distinct physical
	 * cores rather than sharing HT siblings of one physical core. */
	{
		uint16_t ordered[NCPU];
		uint16_t n_ord = 0;
		uint8_t used_idx[NCPU];
		uint8_t seen_pcore[NCPU];
		memset(used_idx, 0, p->active_thread_count);
		memset(seen_pcore, 0, sizeof(seen_pcore));
		for (uint16_t i = 0; i < p->active_thread_count; i++) {
			uint16_t tid = s->active_ids[i];
			uint16_t c = p->threads[tid].core;
			uint16_t pcore = c;
			if (c < NCPU && sched_siblings[c] < NCPU && sched_siblings[c] < pcore)
				pcore = (uint16_t)sched_siblings[c];
			if (pcore < NCPU && !seen_pcore[pcore]) {
				seen_pcore[pcore] = 1;
				used_idx[i] = 1;
				ordered[n_ord++] = tid;
			}
		}
		for (uint16_t i = 0; i < p->active_thread_count; i++) {
			if (!used_idx[i])
				ordered[n_ord++] = s->active_ids[i];
		}
		for (uint16_t k = 0; k < p->thread_count; k++)
			s->spread_rank[k] = p->thread_count;
		for (uint16_t r = 0; r < n_ord; r++)
			s->spread_rank[ordered[r]] = r;
		if (n_ord > 0) {
			for (uint16_t k = 0; k < p->thread_count; k++)
				s->spread_tbl[k] = ordered[k % n_ord];
		} else {
			memcpy(s->spread_tbl, p->flow_tbl, p->thread_count * sizeof(uint16_t));
		}
	}

	/* Build flat-packed same-L3 active kthread peer groups */
	memset(s->l3_grp_off, 0, p->thread_count * sizeof(uint16_t));
	memset(s->l3_grp_cnt, 0, p->thread_count * sizeof(uint16_t));
	uint8_t visited[NCPU];
	memset(visited, 0, p->active_thread_count);
	uint16_t mpos = 0;
	for (uint16_t i = 0; i < p->active_thread_count; i++) {
		if (visited[i])
			continue;
		uint16_t tid_i = s->active_ids[i];
		uint16_t core_i = p->threads[tid_i].core;
		uint16_t l3_i = (core_i < NCPU) ? mc_cpu_l3[core_i] : 0xffffU;
		uint16_t off = mpos;
		for (uint16_t j = i; j < p->active_thread_count; j++) {
			if (visited[j])
				continue;
			uint16_t tid_j = s->active_ids[j];
			uint16_t core_j = p->threads[tid_j].core;
			uint16_t l3_j = (core_j < NCPU) ? mc_cpu_l3[core_j] : 0xfffeU;
			if (l3_j == l3_i) {
				visited[j] = 1;
				s->l3_members[mpos++] = tid_j;
			}
		}
		uint16_t cnt = (uint16_t)(mpos - off);
		for (uint16_t k = off; k < mpos; k++) {
			uint16_t tk = s->l3_members[k];
			s->l3_grp_off[tk] = off;
			s->l3_grp_cnt[tk] = cnt;
		}
	}
	__atomic_store_n(&mp->core_snap_idx, next, __ATOMIC_RELEASE);
}

void mc_client_attach(struct proc *p)
{
	if (cfg.vfio_directpath || !p || !p->mc)
		return;
	__atomic_store_n(&mc_dp_error[p->uniqid], 0, __ATOMIC_RELEASE);
	mc_update_proc_cores(p);
	mc_publish_poll_mask(p, 1ULL);
	mc_procs[mc_nr_procs++] = proc_get(p);
	mc_rebuild_shared_tab();
	mc_rebuild_all_tabs();
	log_info("mc: attached pid=%d ip=%u.%u.%u.%u lc=%d w_min=%u w_max=%u",
		 p->pid, (p->ip_addr >> 24) & 0xff, (p->ip_addr >> 16) & 0xff,
		 (p->ip_addr >> 8) & 0xff, p->ip_addr & 0xff,
		 p->mc->is_lc, p->mc->w_min, p->mc->w_max);
}

static bool mc_submit_reconf(struct proc *p, enum mc_reconf_op op, uint64_t mask,
			     uint16_t drop_queue, uint16_t worker_id)
{
	struct mc_proc *mp = p->mc;
	struct mc_reconf_req *req = calloc(1, sizeof(*req));

	if (!req)
		return false;
	req->req_id = mc_next_req_id++;
	req->op = op;
	req->p = proc_get(p);
	req->mask = mask;
	req->drop_queue = drop_queue;
	req->worker_id = worker_id;
	req->epoch = __atomic_add_fetch(&mp->reconf_epoch, 1U, __ATOMIC_ACQ_REL);

	mp->reconf_inflight = true;
	mp->pending_req_id = req->req_id;
	mp->pending_op = op;
	mp->pending_mask = mask;
	mp->pending_worker = worker_id;

	if (!dp_clients_send_control(CONTROL_PLANE_MC_RECONF, (unsigned long)req)) {
		mp->reconf_inflight = false;
		mp->pending_op = 0;
		proc_put(p);
		free(req);
		return false;
	}
	return true;
}

void mc_client_begin_detach(struct proc *p)
{
	struct mc_proc *mp;

	if (cfg.vfio_directpath || !p || !p->mc)
		return;
	mp = p->mc;
	if (mp->detaching)
		return;
	__atomic_store_n(&mp->detaching, true, __ATOMIC_RELEASE);
	mc_assign_tx_owners(p, 0);
	mc_rebuild_shared_tab();
	mc_rebuild_all_tabs();

	mp->detach_w0_gen = __atomic_load_n(&mc_workers[0].loop_gen, __ATOMIC_ACQUIRE);
	for (uint16_t w = 0; w < mc_max_workers; w++)
		mc_detach_gen[p->uniqid][w] =
			__atomic_load_n(&mc_workers[w].loop_gen, __ATOMIC_ACQUIRE);

	if (mp->io_mode == MC_MODE_SHARED && !mp->reconf_inflight && mp->pending_op == 0) {
		mp->demote_sent = true;
		mp->demote_done = true;
	} else {
		/* Cancel any pre-submit worker launch. */
		if (!mp->reconf_inflight && mp->pending_op != 0) {
			mp->pending_op = 0;
			mp->pending_mask = 0;
			mp->pending_worker = UINT16_MAX;
		}
		mp->demote_sent = false;
		mp->demote_done = false;
	}
}

void mc_handle_reconf_done(struct mc_reconf_req *req)
{
	struct proc *p = req->p;
	struct mc_proc *mp = p ? p->mc : NULL;
	uint64_t now_tsc = rdtsc();

	if (!p || !mp) {
		if (p)
			proc_put(p);
		free(req);
		return;
	}

	mp->reconf_inflight = false;
	mp->pending_op = 0;
	mp->pending_mask = 0;
	mp->pending_worker = UINT16_MAX;

	if (mp->detaching) {
		if (req->op == MC_RECONF_DEMOTE_PROC) {
			mp->demote_done = true;
			__atomic_store_n(&mp->rss_mask, 0, __ATOMIC_RELEASE);
			for (uint16_t w = 1; w < mc_max_workers; w++) {
				if (mc_workers[w].owner_proc == p)
					mc_begin_drain_worker(&mc_workers[w], now_tsc);
			}
		}
		proc_put(p);
		free(req);
		return;
	}

	if (req->status != 0) {
		if (req->op == MC_RECONF_PROMOTE_PROC) {
			__atomic_store_n(&mp->io_mode, MC_MODE_SHARED, __ATOMIC_RELEASE);
			for (uint16_t w = 1; w < mc_max_workers; w++) {
				if (mc_workers[w].owner_proc == p)
					mc_begin_drain_worker(&mc_workers[w], now_tsc);
			}
		} else if (req->op == MC_RECONF_UPDATE_PROC_RSS &&
			   req->worker_id < mc_max_workers) {
			mc_begin_drain_worker(&mc_workers[req->worker_id], now_tsc);
		} else if (req->op == MC_RECONF_DEMOTE_PROC) {
			__atomic_store_n(&mp->io_mode, MC_MODE_DEDICATED, __ATOMIC_RELEASE);
			mc_rebuild_shared_tab();
		}
		proc_put(p);
		free(req);
		return;
	}

	switch (req->op) {
	case MC_RECONF_PROMOTE_PROC:
		__atomic_store_n(&mp->rss_mask, req->mask, __ATOMIC_RELEASE);
		__atomic_store_n(&mp->io_mode, MC_MODE_DEDICATED, __ATOMIC_RELEASE);
		__atomic_add_fetch(&mp->reconf_epoch, 1U, __ATOMIC_ACQ_REL);
		mc_rebuild_shared_tab();
		mc_promo_w0_gen[p->uniqid] =
			__atomic_load_n(&mc_workers[0].loop_gen, __ATOMIC_ACQUIRE);
		mp->clear_shared_bit_pending = true;
		mc_assign_tx_owners(p, req->mask);
		mc_rebuild_member_snap(p);
		log_info("mc: pid=%d PROMOTED to DEDICATED rss_mask=0x%lx", p->pid, req->mask);
		break;
	case MC_RECONF_UPDATE_PROC_RSS:
		__atomic_store_n(&mp->rss_mask, req->mask, __ATOMIC_RELEASE);
		__atomic_add_fetch(&mp->reconf_epoch, 1U, __ATOMIC_ACQ_REL);
		mc_assign_tx_owners(p, req->mask);
		if (req->drop_queue != UINT16_MAX && req->drop_queue < mc_max_workers)
			mc_begin_drain_worker(&mc_workers[req->drop_queue], now_tsc);
		mc_rebuild_member_snap(p);
		log_info("mc: pid=%d UPDATED DEDICATED rss_mask=0x%lx drop_q=%u",
			 p->pid, req->mask, req->drop_queue);
		break;
	case MC_RECONF_DEMOTE_PROC:
		__atomic_store_n(&mp->rss_mask, 1ULL, __ATOMIC_RELEASE);
		__atomic_add_fetch(&mp->reconf_epoch, 1U, __ATOMIC_ACQ_REL);
		mc_assign_tx_owners(p, 1ULL);
		bool any = false;
		for (uint16_t w = 1; w < mc_max_workers; w++) {
			if (mc_workers[w].owner_proc == p) {
				mc_begin_drain_worker(&mc_workers[w], now_tsc);
				any = true;
			}
		}
		if (!any)
			__atomic_store_n(&mp->io_mode, MC_MODE_SHARED, __ATOMIC_RELEASE);
		log_info("mc: pid=%d DEMOTED to SHARED", p->pid);
		break;
	default:
		break;
	}

	proc_put(p);
	free(req);
}

static bool mc_proc_has_dedicated_workers(const struct proc *p, bool *any_transitioning)
{
	bool any = false;

	if (any_transitioning)
		*any_transitioning = false;
	for (uint16_t w = 1; w < mc_max_workers; w++) {
		const struct mc_worker *wk = &mc_workers[w];
		if (wk->owner_proc != p)
			continue;
		any = true;
		if (any_transitioning && wk->state != MC_W_ACTIVE_DEDICATED)
			*any_transitioning = true;
	}
	return any;
}

static int mc_find_parked_worker(void)
{
	for (uint16_t w = 1; w < mc_max_workers; w++) {
		if (mc_workers[w].state == MC_W_PARKED &&
		    mc_workers[w].core == NCPU &&
		    __atomic_load_n(&mc_workers[w].parked_ack, __ATOMIC_ACQUIRE))
			return (int)w;
	}
	return -1;
}

static void mc_progress_workers(uint64_t now_tsc)
{
	for (uint16_t wid = 1; wid < mc_max_workers; wid++) {
		struct mc_worker *w = &mc_workers[wid];
		if (w->state == MC_W_STARTING) {
			if (__atomic_load_n(&w->ready_ack, __ATOMIC_ACQUIRE)) {
				int next = w->target_is_dedicated ? MC_W_ACTIVE_DEDICATED
								  : MC_W_ACTIVE_SHARED;
				__atomic_store_n(&w->state, next, __ATOMIC_RELEASE);
				if (w->owner_proc && w->owner_proc->mc) {
					if (w->owner_proc->mc->detaching)
						mc_begin_drain_worker(w, now_tsc);
					else
						mc_rebuild_member_snap(w->owner_proc);
				}
			}
		} else if (w->state == MC_W_DRAINING) {
			bool clean_done = __atomic_load_n(&w->rx_quiet, __ATOMIC_ACQUIRE) &&
					  __atomic_load_n(&w->tx_drained, __ATOMIC_ACQUIRE) &&
					  __atomic_load_n(&w->inflight_mbufs, __ATOMIC_ACQUIRE) == 0;
			bool force_done = __atomic_load_n(&w->force_done, __ATOMIC_ACQUIRE);
			if (clean_done || force_done) {
				struct proc *old_p = w->owner_proc;
				__atomic_store_n(&w->owner_proc, NULL, __ATOMIC_RELEASE);
				__atomic_store_n(&w->state, MC_W_PARKED, __ATOMIC_RELEASE);
				if (old_p) {
					if (old_p->mc) {
						mc_rebuild_member_snap(old_p);
						if (old_p->mc->io_mode == MC_MODE_DEMOTING &&
						    !mc_proc_has_dedicated_workers(old_p, NULL))
							__atomic_store_n(&old_p->mc->io_mode,
									 MC_MODE_SHARED,
									 __ATOMIC_RELEASE);
					}
					proc_put(old_p);
				}
			} else if (!w->force_drop &&
				   now_tsc - w->drain_start_tsc >=
					   MC_T_DRAIN_MAX_US * cycles_per_us) {
				__atomic_store_n(&w->force_drop, true, __ATOMIC_RELEASE);
				if (w->owner_proc && w->owner_proc->mc)
					w->owner_proc->mc->stats.drain_aborts++;
				log_warn("mc: w%u drain timeout (>%lluus), forcing drop",
					 wid, (unsigned long long)MC_T_DRAIN_MAX_US);
			}
		} else if (w->state == MC_W_PARKED && w->core != NCPU) {
			if (__atomic_load_n(&w->parked_ack, __ATOMIC_ACQUIRE)) {
				unsigned int old_core = w->core;
				w->core = NCPU;
				sched_release_worker_core(old_core);
			}
		}
	}
}

static bool mc_all_workers_past_detach(uint16_t uniqid)
{
	for (uint16_t w = 0; w < mc_max_workers; w++) {
		if (mc_workers[w].state == MC_W_PARKED &&
		    __atomic_load_n(&mc_workers[w].parked_ack, __ATOMIC_ACQUIRE))
			continue;
		if (__atomic_load_n(&mc_workers[w].loop_gen, __ATOMIC_ACQUIRE) <=
		    mc_detach_gen[uniqid][w])
			return false;
	}
	return true;
}

static void mc_progress_procs(uint64_t now_tsc)
{
	uint16_t i = 0;

	while (i < mc_nr_procs) {
		struct proc *p = mc_procs[i];
		struct mc_proc *mp = p->mc;

		if (unlikely(__atomic_load_n(&mc_dp_error[p->uniqid], __ATOMIC_ACQUIRE) && !p->kill && !mp->detaching)) {
			p->dataplane_error = true;
			dp_clients_remove_client(p);
			continue;
		}

		if (unlikely(mp->detaching)) {
			if (!mp->demote_sent && !mp->reconf_inflight) {
				if (mc_submit_reconf(p, MC_RECONF_DEMOTE_PROC, 0,
						     UINT16_MAX, UINT16_MAX))
					mp->demote_sent = true;
			}
			for (uint16_t w = 1; w < mc_max_workers; w++) {
				if (mc_workers[w].owner_proc == p &&
				    mc_workers[w].state == MC_W_ACTIVE_DEDICATED &&
				    mp->demote_done)
					mc_begin_drain_worker(&mc_workers[w], now_tsc);
			}
			if (mp->demote_done &&
			    !mc_proc_has_dedicated_workers(p, NULL) &&
			    mc_all_workers_past_detach(p->uniqid)) {
				mc_procs[i] = mc_procs[--mc_nr_procs];
				proc_put(p);
				continue;
			}
			i++;
			continue;
		}

		/* Service lockless wakeup hints posted by DPDK workers */
		if (unlikely(__atomic_load_n(&mp->need_wake, __ATOMIC_ACQUIRE))) {
			__atomic_store_n(&mp->need_wake, 0, __ATOMIC_RELEASE);
			for (uint16_t k = 0; k < p->thread_count; k++) {
				struct thread *th = &p->threads[k];
				if (__atomic_load_n(&th->rx_notify, __ATOMIC_ACQUIRE)) {
					__atomic_store_n(&th->rx_notify, 0, __ATOMIC_RELEASE);
					thread_enable_sched_poll(th);
				}
			}
			if (!p->kill) {
				if (sched_threads_active(p) == 0)
					sched_add_core(p);
				if (!proc_is_sched_polled(p) && !proc_on_timer_wheel(p))
					proc_enable_sched_poll_nocheck(p);
			}
		}

		/* Submit staged promotion/scale-up once launched workers report ready_ack */
		if (unlikely(mp->pending_op != 0 && !mp->reconf_inflight)) {
			bool all_ready = true;
			for (uint16_t w = 1; w < mc_max_workers; w++) {
				if (!(mp->pending_mask & (1ULL << w)))
					continue;
				if (mc_workers[w].owner_proc != p ||
				    mc_workers[w].state != MC_W_ACTIVE_DEDICATED) {
					all_ready = false;
					break;
				}
			}
			if (all_ready) {
				mc_publish_poll_mask(p, mp->poll_mask | mp->pending_mask);
				mc_rebuild_member_snap(p);
				mc_submit_reconf(p, (enum mc_reconf_op)mp->pending_op,
						 mp->pending_mask, UINT16_MAX,
						 mp->pending_worker);
			}
		}

		/* Safely trim bit 0 / retired worker bits from poll_mask once queues empty */
		uint64_t pmask = mp->poll_mask;
		uint64_t rmask = mp->rss_mask;
		uint64_t new_pmask = pmask;
		if (mp->clear_shared_bit_pending && mp->io_mode == MC_MODE_DEDICATED &&
		    !(rmask & 1ULL)) {
			if (__atomic_load_n(&mc_workers[0].loop_gen, __ATOMIC_ACQUIRE) >
				    mc_promo_w0_gen[p->uniqid] &&
			    mc_all_rxq_empty(p, 0)) {
				new_pmask &= ~1ULL;
				mp->clear_shared_bit_pending = false;
			}
		}
		for (uint16_t w = 1; w < mc_max_workers; w++) {
			uint64_t bit = 1ULL << w;
			if (!(new_pmask & bit) || (rmask & bit) || (mp->pending_mask & bit))
				continue;
			if (mc_workers[w].owner_proc != p && mc_all_rxq_empty(p, w))
				new_pmask &= ~bit;
		}
		if (unlikely(new_pmask != pmask))
			mc_publish_poll_mask(p, new_pmask);

		i++;
	}
}

static bool mc_launch_promotion(struct proc *p, uint16_t want_w, uint64_t now_tsc)
{
	struct mc_proc *mp = p->mc;
	uint64_t new_mask = 0;
	uint16_t started = 0;

	for (uint16_t k = 0; k < want_w; k++) {
		int wid = mc_find_parked_worker();
		unsigned int core;
		if (wid < 0)
			break;
		if (sched_acquire_worker_core(true, &core) != 0)
			break;
		mc_start_worker(&mc_workers[wid], core, true, p);
		new_mask |= 1ULL << wid;
		started++;
	}
	if (started == 0)
		return false;

	__atomic_store_n(&mp->io_mode, MC_MODE_PROMOTING, __ATOMIC_RELEASE);
	mp->pending_op = MC_RECONF_PROMOTE_PROC;
	mp->pending_mask = new_mask;
	mp->pending_worker = UINT16_MAX;
	mp->stats.promotions++;
	mp->last_scale_tsc = now_tsc;
	mp->promo_streak = 0;
	return true;
}

static void mc_sched_eval(uint64_t now_tsc)
{
	const float alpha = 0.25f;

	for (uint16_t wid = 0; wid < mc_max_workers; wid++) {
		struct mc_worker *w = &mc_workers[wid];
		uint64_t cur_busy = ACCESS_ONCE(w->st.busy_cycles);
		uint64_t cur_tot = ACCESS_ONCE(w->st.total_cycles);
		uint64_t cur_rx = ACCESS_ONCE(w->st.rx_pkts);
		uint64_t db = cur_busy - w->prev_st.busy_cycles;
		uint64_t dt = cur_tot - w->prev_st.total_cycles;
		uint64_t drx = cur_rx - w->prev_st.rx_pkts;
		w->prev_st.busy_cycles = cur_busy;
		w->prev_st.total_cycles = cur_tot;
		w->prev_st.rx_pkts = cur_rx;
		if (w->state == MC_W_ACTIVE_SHARED || w->state == MC_W_ACTIVE_DEDICATED) {
			float u = (dt > 0) ? ((float)db / (float)dt) : 0.0f;
			w->ewma_util = alpha * u + (1.0f - alpha) * w->ewma_util;
			uint32_t prev_q8 = __atomic_load_n(&w->ewma_rx_q8, __ATOMIC_RELAXED);
			uint32_t cur_q8 = (drx > (UINT32_MAX >> 8)) ? UINT32_MAX : (uint32_t)(drx << 8);
			uint32_t next_q8 = prev_q8 - (prev_q8 >> 3) + (cur_q8 >> 3);
			__atomic_store_n(&w->ewma_rx_q8, next_q8, __ATOMIC_RELEASE);
		} else {
			w->ewma_util = 0.0f;
			__atomic_store_n(&w->ewma_rx_q8, 0U, __ATOMIC_RELEASE);
		}
	}

	float w0_util = mc_workers[0].ewma_util;
	if (!mc_can_steer())
		return;

	for (uint16_t i = 0; i < mc_nr_procs; i++) {
		struct proc *p = mc_procs[i];
		struct mc_proc *mp = p->mc;
		if (!mp || !mp->is_lc || mp->detaching || p->kill || mp->w_max == 0)
			continue;
		if (mp->reconf_inflight || mp->pending_op != 0)
			continue;

		if (mp->io_mode == MC_MODE_SHARED) {
			uint64_t spkts = ACCESS_ONCE(mp->shared_pkts);
			uint64_t dpkts = spkts - mp->last_shared_pkts;
			mp->last_shared_pkts = spkts;

			if (mp->w_min > 0) {
				mc_launch_promotion(p, mp->w_min, now_tsc);
				continue;
			}
			if ((w0_util >= MC_SHARED_PROMO_UTIL && dpkts >= MC_SHARED_PROMO_PKTS) ||
			    dpkts >= MC_PROMO_DIRECT_TWO_PKTS)
				mp->promo_streak++;
			else
				mp->promo_streak = 0;

			if (mp->promo_streak >= MC_N_PROMO &&
			    now_tsc - mp->last_scale_tsc >= MC_COOL_UP_US * cycles_per_us) {
				uint16_t want = (dpkts >= MC_PROMO_DIRECT_TWO_PKTS &&
						 mp->w_max >= 2) ? 2 : 1;
				mc_launch_promotion(p, want, now_tsc);
			}
		} else if (mp->io_mode == MC_MODE_DEDICATED) {
			bool transitioning = false;
			uint16_t W = 0;
			float u_sum = 0.0f;
			bool any_over = false;
			uint64_t rxq_full_sum = 0, cpu_sum = 0, tx_bp_sum = 0, tx_calls_sum = 0;
			uint64_t ded_pkts_sum = 0;

			mc_proc_has_dedicated_workers(p, &transitioning);
			if (transitioning)
				continue;

			uint32_t min_rx_q8 = UINT32_MAX;
			uint32_t max_ready_rx_q8 = 0;
			for (uint16_t wid = 1; wid < mc_max_workers; wid++) {
				struct mc_worker *w = &mc_workers[wid];
				if (w->owner_proc != p || w->state != MC_W_ACTIVE_DEDICATED)
					continue;
				W++;
				u_sum += w->ewma_util;
				uint32_t wrx = __atomic_load_n(&w->ewma_rx_q8, __ATOMIC_RELAXED);
				if (wrx < min_rx_q8)
					min_rx_q8 = wrx;
				if (__atomic_load_n(&w->hot_flow.state, __ATOMIC_RELAXED) == MC_HF_READY &&
				    wrx > max_ready_rx_q8)
					max_ready_rx_q8 = wrx;
				if (__atomic_load_n(&w->load_state, __ATOMIC_ACQUIRE) ==
				    MC_LOAD_OVERLOADED)
					any_over = true;
				rxq_full_sum += ACCESS_ONCE(w->st.e_rxq_full);
				cpu_sum += ACCESS_ONCE(w->st.e_cpu);
				tx_bp_sum += ACCESS_ONCE(w->st.tx_backpressure);
				tx_calls_sum += ACCESS_ONCE(w->st.tx_calls);
				ded_pkts_sum += ACCESS_ONCE(w->st.rx_pkts) + ACCESS_ONCE(w->st.tx_pkts);
			}
			if (W == 0)
				continue;
			if (mc_has_hotflow_steer && W >= 2 && max_ready_rx_q8 >= (32U << 8) &&
			    (uint64_t)min_rx_q8 * 100ULL < (uint64_t)max_ready_rx_q8 * 80ULL &&
			    now_tsc - mp->last_hf_wake_tsc >= MC_HF_SETTLE_US * cycles_per_us) {
				mp->last_hf_wake_tsc = now_tsc;
				uint64_t one = 1;
				ssize_t wr = write(data_to_control_efd, &one, sizeof(one));
				(void)wr;
			}

			uint64_t d_rxq = rxq_full_sum - mp->last_rxq_full_sum;
			uint64_t d_cpu = cpu_sum - mp->last_cpu_sum;
			uint64_t d_tbp = tx_bp_sum - mp->last_tx_bp_sum;
			uint64_t d_tc = tx_calls_sum - mp->last_tx_calls_sum;
			uint64_t d_pkts = (ded_pkts_sum >= mp->last_ded_pkts_sum) ? (ded_pkts_sum - mp->last_ded_pkts_sum) : 0;
			mp->last_rxq_full_sum = rxq_full_sum;
			mp->last_cpu_sum = cpu_sum;
			mp->last_tx_bp_sum = tx_bp_sum;
			mp->last_tx_calls_sum = tx_calls_sum;
			mp->last_ded_pkts_sum = ded_pkts_sum;

			float u_bar = u_sum / (float)W;
			mp->ewma_util = u_bar;

			/* Enforce w_min upward if initial promotion obtained fewer cores */
			if (W < mp->w_min) {
				int wid = mc_find_parked_worker();
				unsigned int core;
				if (wid >= 0 && sched_acquire_worker_core(true, &core) == 0) {
					mc_start_worker(&mc_workers[wid], core, true, p);
					mp->pending_op = MC_RECONF_UPDATE_PROC_RSS;
					mp->pending_mask = mp->rss_mask | (1ULL << wid);
					mp->pending_worker = (uint16_t)wid;
					mp->stats.scale_ups++;
					mp->last_scale_tsc = now_tsc;
				}
				continue;
			}

			/* Level-1 attribution: rxq_full signals container kthread shortage */
			if (d_rxq > 0 && sched_threads_avail(p) > 0) {
				sched_add_core(p);
				mp->overload_streak = 0;
				continue;
			}

			/* Suppress scale-up under NIC TX ring backpressure */
			if (d_tc > 16 && d_tbp * 4ULL > d_tc) {
				mp->overload_streak = 0;
				continue;
			}

			bool worker_hot = (u_bar >= MC_THETA_HI_LC) || any_over || (d_cpu > 0);
			if (worker_hot && W < mp->w_max) {
				mp->overload_streak++;
				mp->underload_streak = 0;
				mp->idle_streak = 0;
				if (mp->overload_streak >= MC_N_UP &&
				    now_tsc - mp->last_scale_tsc >= MC_COOL_UP_US * cycles_per_us) {
					int wid = mc_find_parked_worker();
					unsigned int core;
					if (wid >= 0 && sched_acquire_worker_core(true, &core) == 0) {
						mc_start_worker(&mc_workers[wid], core, true, p);
						mp->pending_op = MC_RECONF_UPDATE_PROC_RSS;
						mp->pending_mask = mp->rss_mask | (1ULL << wid);
						mp->pending_worker = (uint16_t)wid;
						mp->stats.scale_ups++;
						mp->last_scale_tsc = now_tsc;
						mp->overload_streak = 0;
					}
				}
				continue;
			}
			mp->overload_streak = 0;

			if (W > mp->w_min && W >= 2) {
				float u_pred = u_bar * (float)W / (float)(W - 1U);
				if (u_pred < MC_THETA_SAFE_LC && !any_over && !(W == 2 && d_pkts >= MC_PROMO_DIRECT_TWO_PKTS / 2U))
					mp->underload_streak++;
				else
					mp->underload_streak = 0;
				if (mp->underload_streak >= MC_N_DOWN &&
				    now_tsc - mp->last_scale_tsc >=
					    MC_COOL_DOWN_US * cycles_per_us) {
					uint16_t victim = UINT16_MAX;
					float best_u = 2.0f;
					for (uint16_t wid = 1; wid < mc_max_workers; wid++) {
						struct mc_worker *w = &mc_workers[wid];
						if (w->owner_proc != p ||
						    w->state != MC_W_ACTIVE_DEDICATED)
							continue;
						if (w->ewma_util <= best_u) {
							best_u = w->ewma_util;
							victim = wid;
						}
					}
					if (victim != UINT16_MAX &&
					    mc_submit_reconf(p, MC_RECONF_UPDATE_PROC_RSS,
							     mp->rss_mask & ~(1ULL << victim),
							     victim, UINT16_MAX)) {
						mp->stats.scale_downs++;
						mp->last_scale_tsc = now_tsc;
						mp->underload_streak = 0;
					}
				}
			} else if (W == 1 && mp->w_min == 0) {
				if (u_bar < 0.05f && d_pkts < (MC_SHARED_PROMO_PKTS / 2U) &&
				    (w0_util + u_bar) < MC_THETA_MERGE_SHARED && !any_over)
					mp->idle_streak++;
				else
					mp->idle_streak = 0;
				if (mp->idle_streak >= MC_N_DEMOTE &&
				    now_tsc - mp->last_scale_tsc >=
					    MC_COOL_DOWN_US * cycles_per_us) {
					__atomic_store_n(&mp->io_mode, MC_MODE_DEMOTING,
							 __ATOMIC_RELEASE);
					mp->clear_shared_bit_pending = false;
					mc_publish_poll_mask(p, mp->poll_mask | 1ULL);
					mc_rebuild_shared_tab();
					if (mc_submit_reconf(p, MC_RECONF_DEMOTE_PROC, 1ULL,
							     UINT16_MAX, UINT16_MAX)) {
						mp->stats.demotions++;
						mp->last_scale_tsc = now_tsc;
						mp->idle_streak = 0;
					} else {
						__atomic_store_n(&mp->io_mode, MC_MODE_DEDICATED,
								 __ATOMIC_RELEASE);
						mc_rebuild_shared_tab();
					}
				}
			}
		}
	}
}

void mc_sched_poll(void)
{
	uint64_t now_tsc = rdtsc();

	mc_progress_workers(now_tsc);
	mc_progress_procs(now_tsc);
	if (unlikely(now_tsc - mc_last_eval_tsc >= MC_EVAL_INTERVAL_US * cycles_per_us)) {
		mc_last_eval_tsc = now_tsc;
		mc_sched_eval(now_tsc);
	}
}

void mc_print_stats(void)
{
	static const char *const st_names[] = {
		"PARKED", "STARTING", "SHARED", "DEDICATED", "DRAINING",
	};

	if (cfg.vfio_directpath)
		return;

	static uint64_t prev_rx[IOK_MC_MAX_WORKERS], prev_drop[IOK_MC_MAX_WORKERS], prev_ded_rx;
	uint64_t sum_rx = 0, sum_ded_rx = 0, sum_drop = 0;
	for (uint16_t i = 0; i < mc_max_workers; i++) {
		uint64_t r = ACCESS_ONCE(mc_workers[i].st.rx_pkts);
		uint64_t d = ACCESS_ONCE(mc_workers[i].st.e_drop);
		uint64_t dr = r - prev_rx[i];
		uint64_t dd = d - prev_drop[i];
		prev_rx[i] = r;
		prev_drop[i] = d;
		sum_rx += dr;
		sum_drop += dd;
		if (i > 0)
			sum_ded_rx += r;
	}
	uint64_t d_ded = sum_ded_rx - prev_ded_rx;
	prev_ded_rx = sum_ded_rx;
	printf("MC_SUM rx_s=%lu ded_rx_s=%lu drop_s=%lu\n", sum_rx, d_ded, sum_drop);
	printf("MC_CTL hf_add=%lu hf_move=%lu hf_age=%lu hf_rej=%lu reconf_ok=%lu reconf_fail=%lu\n",
	       mc_stat_hf_installed, mc_stat_hf_moved, mc_stat_hf_aged,
	       mc_stat_hf_rejected, mc_stat_reconf_ok, mc_stat_reconf_fail);
	for (uint16_t i = 0; i < mc_max_workers; i++) {
		struct mc_worker *w = &mc_workers[i];
		int st = __atomic_load_n(&w->state, __ATOMIC_RELAXED);
		const char *sn = (st >= 0 && st <= MC_W_DRAINING) ? st_names[st] : "?";
		printf("MC_W%u state=%s core=%u load=%d util=%.2f rx=%lu tx=%lu "
		       "steal_ok=%lu steal_pkts=%lu hf_req=%lu sock_hit=%lu l3_spill=%lu "
		       "rxq_full=%lu slot_empty=%lu drop=%lu\n",
		       i, sn, ACCESS_ONCE(w->core),
		       __atomic_load_n(&w->load_state, __ATOMIC_RELAXED),
		       w->ewma_util, ACCESS_ONCE(w->st.rx_pkts), ACCESS_ONCE(w->st.tx_pkts),
		       ACCESS_ONCE(w->st.steal_ok), ACCESS_ONCE(w->st.steal_pkts),
		       ACCESS_ONCE(w->st.hotflow_reqs), ACCESS_ONCE(w->st.kth_sock_hit),
		       ACCESS_ONCE(w->st.kth_l3_spill), ACCESS_ONCE(w->st.e_rxq_full),
		       ACCESS_ONCE(w->st.e_slot_empty), ACCESS_ONCE(w->st.e_drop));
	}
}
