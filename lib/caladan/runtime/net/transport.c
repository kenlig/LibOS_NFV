/*
 * transport.c - handles transport protocol packets (UDP and TCP)
 */


#include <base/hash.h>
#include <base/list.h>
#include <base/stddef.h>
#include <net/ip.h>
#include <runtime/net.h>
#include <runtime/rculist.h>
#include <runtime/smalloc.h>
#include <runtime/sync.h>

#include <base/log.h>

#include "defs.h"

#define TRANS_TBL_SIZE		16384
#define PORT_USAGE_TBL_SIZE	1024

/* ephemeral port definitions (IANA suggested range) */
#define MIN_EPHEMERAL		49152
#define MAX_EPHEMERAL		65535

/* a seed value for transport handler table hashing calculations */
static uint32_t trans_seed;

static inline uint32_t trans_hash_3tuple(uint8_t proto, struct netaddr laddr)
{
	return hash_crc32c_one(trans_seed,
		(uint64_t)laddr.ip | ((uint64_t)laddr.port << 32) |
		((uint64_t)proto << 48));
}

static inline uint32_t trans_hash_5tuple(uint8_t proto, struct netaddr laddr,
				         struct netaddr raddr)
{
	return hash_crc32c_two(trans_seed,
		(uint64_t)laddr.ip | ((uint64_t)laddr.port << 32),
		(uint64_t)raddr.ip | ((uint64_t)raddr.port << 32) |
		((uint64_t)proto << 48));
}

static DEFINE_SPINLOCK(trans_lock);
static struct rcu_hlist_head trans_tbl[TRANS_TBL_SIZE];
static struct list_head used_ports[PORT_USAGE_TBL_SIZE];
static uint16_t udp_slot_ref[NCPU];

/* O(1) RCU-protected flat cache for UDP 3-tuple / SO_REUSEPORT socket lookup */
struct udp_rp_snap {
	struct rcu_head		rcu;
	uint32_t		laddr_ip;
	uint16_t		port;
	uint16_t		count;
	struct trans_entry	*entries[];
};

static struct udp_rp_snap *udp_rp_cache[IOK_MC_UDP_HINT_SIZE];
static uint32_t udp_5tuple_cnt;

static void udp_rp_snap_free(struct rcu_head *h)
{
	struct udp_rp_snap *s = container_of(h, struct udp_rp_snap, rcu);
	sfree(s);
}

static void udp_rp_cache_rebuild(uint16_t port)
{
	struct trans_entry *found[NCPU];
	uint16_t n = 0;
	uint32_t first_ip = 0;
	bool mixed_ip = false;
	struct rcu_hlist_node *node;
	struct trans_entry *pos;

	assert_spin_lock_held(&trans_lock);
	if (port == 0)
		return;

	/* Scan both specific local IP (netcfg.addr) and INADDR_ANY (0) buckets */
	struct netaddr addrs[2] = {
		{ .ip = netcfg.addr, .port = port },
		{ .ip = 0, .port = port },
	};
	for (int a = 0; a < 2; a++) {
		if (a == 1 && addrs[0].ip == 0)
			break;
		uint32_t h = trans_hash_3tuple(IPPROTO_UDP, addrs[a]);
		rcu_hlist_for_each(&trans_tbl[h % TRANS_TBL_SIZE], node, true) {
			pos = rcu_hlist_entry(node, struct trans_entry, link);
			if (pos->match != TRANS_MATCH_3TUPLE ||
			    pos->proto != IPPROTO_UDP ||
			    pos->laddr.port != port ||
			    pos->laddr.ip != addrs[a].ip)
				continue;
			if (n == 0)
				first_ip = pos->laddr.ip;
			else if (pos->laddr.ip != first_ip)
				mixed_ip = true;
			if (n < NCPU)
				found[n++] = pos;
		}
	}

	uint32_t slot = port & IOK_MC_UDP_HINT_MASK;
	struct udp_rp_snap *old = udp_rp_cache[slot];
	/* Do not overwrite another port sharing this slot if current port became empty */
	if (n == 0) {
		if (old && old->port == port) {
			store_release(&udp_rp_cache[slot], NULL);
			rcu_free(&old->rcu, udp_rp_snap_free);
		}
		return;
	}
	if (mixed_ip) {
		if (old && old->port == port) {
			store_release(&udp_rp_cache[slot], NULL);
			rcu_free(&old->rcu, udp_rp_snap_free);
		}
		return;
	}

	struct udp_rp_snap *ns = smalloc(sizeof(*ns) + n * sizeof(ns->entries[0]));
	if (!ns)
		return;
	ns->laddr_ip = first_ip;
	ns->port = port;
	ns->count = n;
	for (uint16_t i = 0; i < n; i++)
		ns->entries[i] = found[i];
	store_release(&udp_rp_cache[slot], ns);
	if (old)
		rcu_free(&old->rcu, udp_rp_snap_free);
}

static uint8_t udp_affinity_alloc_slot(void)
{
	uint32_t nks = maxks ? maxks : 1U;
	if (nks > NCPU)
		nks = NCPU;
	if (nks > 254U)
		nks = 254U;
	uint32_t best = 0;
	uint16_t best_ref = udp_slot_ref[0];
	for (uint32_t i = 1; i < nks; i++) {
		if (udp_slot_ref[i] < best_ref) {
			best_ref = udp_slot_ref[i];
			best = i;
		}
	}
	udp_slot_ref[best]++;
	return (uint8_t)best;
}

static void udp_affinity_release_slot(struct lport_entry *tok)
{
	if (tok->affinity_slot != IOK_MC_UDP_HINT_NO_KT) {
		if (tok->affinity_slot < NCPU && udp_slot_ref[tok->affinity_slot] > 0)
			udp_slot_ref[tok->affinity_slot]--;
		tok->affinity_slot = IOK_MC_UDP_HINT_NO_KT;
	}
}

struct netaddr get_netaddr(bind_token_t *token)
{
	return token->laddr;
}

static bool is_valid_local_ip(uint32_t ip)
{
	return ip == 0 || ip == MAKE_IP_ADDR(127, 0, 0, 1) || ip == netcfg.addr;
}

/* lookup a port entry in the usage table */
static struct lport_entry *lport_lookup(uint8_t proto, struct netaddr laddr,
                                        bool create)
{
	struct lport_entry *pos;

	assert_spin_lock_held(&trans_lock);

	uint32_t hash = hash_crc32c_one(trans_seed,
		(uint64_t)laddr.ip | ((uint64_t)laddr.port << 32) |
		((uint64_t)proto << 48));
	hash %= PORT_USAGE_TBL_SIZE;

	list_for_each(&used_ports[hash], pos, link) {
		if (pos->proto == proto && pos->laddr.ip == laddr.ip &&
		    pos->laddr.port == laddr.port)
			return pos;
	}

	if (!create)
		return NULL;

	pos = smalloc(sizeof(*pos));
	if (!pos)
		return NULL;

	pos->proto = proto;
	pos->laddr = laddr;
	pos->nr_active_entries = 0;
	pos->nr_reserved_entries = 0;
	pos->affinity_slot = IOK_MC_UDP_HINT_NO_KT;
	pos->reuse_port = false;
	list_add(&used_ports[hash], &pos->link);

	return pos;
}

static int __trans_reserve_port(struct netaddr laddr, uint8_t proto,
                                bool reuse_port, bind_token_t **token)
{
	struct lport_entry *lport;
	size_t existing_entries;

	spin_lock_np(&trans_lock);
	lport = lport_lookup(proto, laddr, true /* create */);
	if (!lport) {
		spin_unlock_np(&trans_lock);
		return -ENOMEM;
	}

	existing_entries = lport->nr_active_entries + lport->nr_reserved_entries;

	if (existing_entries > 0 && (!lport->reuse_port || !reuse_port)) {
		spin_unlock_np(&trans_lock);
		return -EADDRINUSE;
	}

	/* the first time we reserve a port, we set the reuse_port flag */
	if (existing_entries == 0)
		lport->reuse_port = reuse_port;

	lport->nr_reserved_entries++;
	*token = lport;
	spin_unlock_np(&trans_lock);
	return 0;
}

int trans_reserve_port(struct netaddr *laddr, uint8_t proto, bool reuse_port,
                       bind_token_t **token)
{
	uint16_t offset, next_ephemeral = 0;
	uint16_t num_ephemeral = MAX_EPHEMERAL - MIN_EPHEMERAL + 1;
	int ret;

	/* only can support one local IP so far */
	if (!is_valid_local_ip(laddr->ip))
		return -EINVAL;

	if (laddr->port == 0) {
		offset = rand_crc32c(netcfg.addr);

		while (next_ephemeral < num_ephemeral) {
			uint32_t port = MIN_EPHEMERAL +
					(next_ephemeral++ + offset) % num_ephemeral;

			laddr->port = port;
			ret = __trans_reserve_port(*laddr, proto, reuse_port, token);
			if (ret != -EADDRINUSE)
				return ret;
		}

		return -EADDRNOTAVAIL;
	}

	return __trans_reserve_port(*laddr, proto, reuse_port, token);
}

void trans_release_port(bind_token_t *token)
{
	size_t total_entries;
	spin_lock_np(&trans_lock);
	assert(token->nr_reserved_entries > 0);
	--token->nr_reserved_entries;
	total_entries = token->nr_active_entries + token->nr_reserved_entries;
	if (!total_entries)
		list_del(&token->link);
	spin_unlock_np(&trans_lock);

	if (!total_entries)
		sfree(token);
}

/**
 * trans_table_add - adds an entry to the match table
 * @e: the entry to add
 *
 * Returns 0 if successful, or -EADDRINUSE if a conflicting entry is already in
 * the table, or -EINVAL if the local port is zero.
 */
int __trans_table_add(struct trans_entry *e, bind_token_t *token)
{
	struct trans_entry *pos;
	struct rcu_hlist_node *node;
	uint32_t idx;
	int ret = -EADDRINUSE;

	/* port zero is reserved for ephemeral port auto-assign */
	if (e->laddr.port == 0 || !is_valid_local_ip(e->laddr.ip))
		return -EINVAL;

	assert(!token || token->laddr.ip == e->laddr.ip);
	assert(!token || token->laddr.port == e->laddr.port);
	assert(!token || token->proto == e->proto);

	assert_valid_match(e->match);
	if (e->match == TRANS_MATCH_3TUPLE)
		idx = trans_hash_3tuple(e->proto, e->laddr);
	else
		idx = trans_hash_5tuple(e->proto, e->laddr, e->raddr);
	idx %= TRANS_TBL_SIZE;

	spin_lock_np(&trans_lock);

	// Check for 5-tuple conflicts.
	if (e->match == TRANS_MATCH_5TUPLE) {
		rcu_hlist_for_each(&trans_tbl[idx], node, true) {
			pos = rcu_hlist_entry(node, struct trans_entry, link);
			if (pos->match == TRANS_MATCH_5TUPLE &&
				e->proto == pos->proto &&
				e->laddr.ip == pos->laddr.ip &&
				e->laddr.port == pos->laddr.port &&
				e->raddr.ip == pos->raddr.ip &&
				e->raddr.port == pos->raddr.port) {
				goto out;
			}
		}
	}

	// Check for 3 tuple conflicts and conflicts with reserved ports.
	if (!token) {
		// If there is no existing entry, add one to prevent someone from
		// attempting to bind (reserve) the same port.
		token = lport_lookup(e->proto, e->laddr, true /* create */);
		if (!token) {
			ret = -ENOMEM;
			goto out;
		}

		if (!token->nr_active_entries && token->nr_reserved_entries &&
		    !token->reuse_port) {
			ret = -EADDRINUSE;
			goto out;
		}
	} else {
		token->nr_reserved_entries--;
	}

	token->nr_active_entries++;
	e->bind_token = token;
	e->reuse_port = token->reuse_port;
	if (e->proto == IPPROTO_UDP) {
		runtime_udp_sockets_delta(1);
		if (token->nr_active_entries == 1) {
			uint8_t slot = udp_affinity_alloc_slot();
			token->affinity_slot = slot;
			runtime_udp_hint_update_count(e->laddr.port, 1, slot);
		} else {
			udp_affinity_release_slot(token);
			runtime_udp_hint_update_count(e->laddr.port,
						      token->nr_active_entries,
						      IOK_MC_UDP_HINT_NO_KT);
		}
	}

	rcu_hlist_add_head(&trans_tbl[idx], &e->link);
	if (e->proto == IPPROTO_UDP) {
		if (e->match == TRANS_MATCH_5TUPLE)
			__atomic_fetch_add(&udp_5tuple_cnt, 1U, __ATOMIC_RELEASE);
		else
			udp_rp_cache_rebuild(e->laddr.port);
	}
	ret = 0;

out:
	spin_unlock_np(&trans_lock);
	return ret;
}

/**
 * trans_table_add_with_ephemeral_port - adds an entry to the match table
 * while automatically selecting the local port number
 * @e: the entry to add
 *
 * We use algorithm 3 from RFC 6056.
 *
 * Returns 0 if successful or -EADDRNOTAVAIL if all ports are taken.
 */
int trans_table_add_with_ephemeral_port(struct trans_entry *e)
{
	uint16_t offset, next_ephemeral = 0;
	uint16_t num_ephemeral = MAX_EPHEMERAL - MIN_EPHEMERAL + 1;
	int ret;

	assert_valid_match(e->match);
	e->laddr.port = 0;
	if (e->match == TRANS_MATCH_3TUPLE)
		offset = trans_hash_3tuple(e->proto, e->laddr);
	else
		offset = trans_hash_5tuple(e->proto, e->laddr, e->raddr);

	offset += rand_crc32c(netcfg.addr);

	while (next_ephemeral < num_ephemeral) {
		uint32_t port = MIN_EPHEMERAL +
				(next_ephemeral++ + offset) % num_ephemeral;
		e->laddr.port = port;
		ret = __trans_table_add(e, NULL);
		if (!ret)
			return 0;
	}

	return -EADDRNOTAVAIL;
}

/**
 * trans_table_remove - removes an entry from the match table
 * @e: the entry to remove
 *
 * The caller is responsible for eventually freeing the object with rcu_free().
 */
void trans_table_remove(struct trans_entry *e)
{
	bind_token_t *bind_token = e->bind_token;

	spin_lock_np(&trans_lock);
	rcu_hlist_del(&e->link);
	if (e->proto == IPPROTO_UDP) {
		if (e->match == TRANS_MATCH_5TUPLE)
			__atomic_fetch_sub(&udp_5tuple_cnt, 1U, __ATOMIC_RELEASE);
		else
			udp_rp_cache_rebuild(e->laddr.port);
	}
	assert(bind_token->nr_active_entries > 0);

	--bind_token->nr_active_entries;
	if (e->proto == IPPROTO_UDP) {
		runtime_udp_sockets_delta(-1);
		if (bind_token->nr_active_entries == 0) {
			udp_affinity_release_slot(bind_token);
			runtime_udp_hint_update_count(e->laddr.port, 0,
						      IOK_MC_UDP_HINT_NO_KT);
		} else if (bind_token->nr_active_entries == 1) {
			uint8_t slot = udp_affinity_alloc_slot();
			bind_token->affinity_slot = slot;
			runtime_udp_hint_update_count(e->laddr.port, 1, slot);
		} else {
			runtime_udp_hint_update_count(e->laddr.port,
						      bind_token->nr_active_entries,
						      IOK_MC_UDP_HINT_NO_KT);
		}
	}
	if (bind_token->nr_active_entries == 0 &&
	    !bind_token->nr_reserved_entries) {
		list_del(&bind_token->link);
		spin_unlock_np(&trans_lock);
		sfree(bind_token);
		return;
	}

	spin_unlock_np(&trans_lock);
}

/* the first 4 bytes are identical for TCP and UDP */
struct l4_hdr {
	uint16_t sport, dport;
};

static size_t trans_lookup_3tuple(struct netaddr laddr, uint8_t proto,
                                  struct trans_entry **matches,
                                  size_t max_matches)
{
	size_t nmatches = 0;
	struct rcu_hlist_node *node;
	struct trans_entry *e;
	uint32_t hash;
	assert_preempt_disabled();


	hash = trans_hash_3tuple(proto, laddr);
	rcu_hlist_for_each(&trans_tbl[hash % TRANS_TBL_SIZE], node, false) {
		e = rcu_hlist_entry(node, struct trans_entry, link);
		if (e->match != TRANS_MATCH_3TUPLE)
			continue;
		if (e->proto != proto)
			continue;
		if (e->laddr.ip != laddr.ip || e->laddr.port != laddr.port)
			continue;
		matches[nmatches++] = e;
		if (!e->reuse_port || nmatches == max_matches)
			break;
	}

	return nmatches;
}

static struct trans_entry *trans_lookup(struct mbuf *m, bool reverse)
{
	const struct ip_hdr *iphdr;
	const struct l4_hdr *l4hdr;
	struct trans_entry *e, *matches[NCPU];
	struct rcu_hlist_node *node;
	struct netaddr laddr, raddr;
	uint32_t hash;
	size_t nmatches;

	assert(rcu_read_lock_held());

	iphdr = mbuf_network_hdr(m, *iphdr);
	if (unlikely(iphdr->proto != IPPROTO_UDP &&
		     iphdr->proto != IPPROTO_TCP))
		return NULL;
	l4hdr = (struct l4_hdr *)mbuf_data(m);
	if (unlikely(mbuf_length(m) < sizeof(*l4hdr)))
		return NULL;

	/* parse the source and destination network address */
	laddr.ip = ntoh32(iphdr->daddr);
	laddr.port = ntoh16(l4hdr->dport);
	raddr.ip = ntoh32(iphdr->saddr);
	raddr.port = ntoh16(l4hdr->sport);

	if (unlikely(reverse))
		swapvars(laddr, raddr);

	/* O(1) fast path for unconnected UDP 3-tuple / SO_REUSEPORT lookup */
	if (likely(!reverse && iphdr->proto == IPPROTO_UDP &&
		   __atomic_load_n(&udp_5tuple_cnt, __ATOMIC_ACQUIRE) == 0U)) {
		struct udp_rp_snap *snap =
			load_acquire(&udp_rp_cache[laddr.port & IOK_MC_UDP_HINT_MASK]);
		if (likely(snap && snap->port == laddr.port &&
			   (snap->laddr_ip == laddr.ip || snap->laddr_ip == 0U))) {
			if (snap->count == 1U)
				return snap->entries[0];
			uint32_t rph = iok_mc_reuseport_hash(raddr.ip, raddr.port,
							     laddr.ip, laddr.port);
			return snap->entries[rph % snap->count];
		}
	}

	/* attempt to find a 5-tuple match */
	hash = trans_hash_5tuple(iphdr->proto, laddr, raddr);
	rcu_hlist_for_each(&trans_tbl[hash % TRANS_TBL_SIZE], node, false) {
		e = rcu_hlist_entry(node, struct trans_entry, link);
		if (e->match != TRANS_MATCH_5TUPLE)
			continue;
		if (e->proto == iphdr->proto &&
		    e->laddr.ip == laddr.ip && e->laddr.port == laddr.port &&
		    e->raddr.ip == raddr.ip && e->raddr.port == raddr.port) {
			return e;
		}
	}

	/* attempt to find a 3-tuple match */
	uint32_t orig_dip = laddr.ip;
	nmatches = trans_lookup_3tuple(laddr, iphdr->proto, matches, NCPU);
	if (!nmatches) {
		laddr.ip = 0; // Check for INADDR_ANY
		nmatches = trans_lookup_3tuple(laddr, iphdr->proto, matches, NCPU);
		if (!nmatches)
			return NULL;
	}

	if (nmatches == 1)
		return matches[0];

	/* Deterministic 4-tuple hash aligned with IOKernel MC SO_REUSEPORT steering
	 * (immune to softirq work-stealing starvation and preserves batching). */
	uint32_t rph = iok_mc_reuseport_hash(raddr.ip, raddr.port, orig_dip, laddr.port);
	return matches[rph % nmatches];
}

/**
 * net_rx_trans - receive an L4 packet
 * m: the mbuf to receive
 */
void net_rx_trans(struct mbuf *m)
{
	const struct ip_hdr *iphdr;
	struct trans_entry *e;

	/* set up the network header pointers */
	mbuf_mark_transport_offset(m);

	rcu_read_lock();
	e = trans_lookup(m, false);
	if (unlikely(!e)) {
		rcu_read_unlock();
		iphdr = mbuf_network_hdr(m, *iphdr);
		if (iphdr->proto == IPPROTO_TCP)
			tcp_rx_closed(m);
		mbuf_free(m);
		return;
	}

	e->ops->recv(e, m);
	rcu_read_unlock();
}

void net_rx_trans_batch(struct mbuf **ms, unsigned int nr)
{
	struct trans_entry *cur_e = NULL;
	struct mbuf *run[64];
	unsigned int nrun = 0;

	rcu_read_lock();
	for (unsigned int i = 0; i < nr; i++) {
		struct mbuf *m = ms[i];
		if (i + 4 < nr)
			prefetch(ms[i + 4]->data);
		mbuf_mark_transport_offset(m);
		struct trans_entry *e = trans_lookup(m, false);
		if (unlikely(!e)) {
			const struct ip_hdr *iphdr = mbuf_network_hdr(m, *iphdr);
			if (iphdr->proto == IPPROTO_TCP) {
				if (nrun) {
					cur_e->ops->recv_batch(cur_e, run, nrun);
					nrun = 0;
					cur_e = NULL;
				}
				rcu_read_unlock();
				tcp_rx_closed(m);
				mbuf_free(m);
				rcu_read_lock();
				continue;
			}
			mbuf_free(m);
			continue;
		}
		if (likely(e->ops->recv_batch != NULL)) {
			if (e == cur_e && nrun < 64) {
				run[nrun++] = m;
			} else {
				if (nrun)
					cur_e->ops->recv_batch(cur_e, run, nrun);
				cur_e = e;
				run[0] = m;
				nrun = 1;
			}
		} else {
			if (nrun) {
				cur_e->ops->recv_batch(cur_e, run, nrun);
				nrun = 0;
				cur_e = NULL;
			}
			e->ops->recv(e, m);
		}
	}
	if (nrun)
		cur_e->ops->recv_batch(cur_e, run, nrun);
	rcu_read_unlock();
}

/**
 * trans_error - reports a network error to the L4 layer
 * @m: the mbuf that triggered the error
 * @err: the suggested ernno to report
 */
void trans_error(struct mbuf *m, int err)
{
	struct trans_entry *e;

	rcu_read_lock();
	e = trans_lookup(m, true);
	if (e && e->ops->err)
		e->ops->err(e, err);
	rcu_read_unlock();
}

/**
 * trans_init - initializes transport protocol infrastructure
 *
 * Returns 0 (always successful).
 */
int trans_init(void)
{
	int i;

	spin_lock_init(&trans_lock);

	for (i = 0; i < TRANS_TBL_SIZE; i++)
		rcu_hlist_init_head(&trans_tbl[i]);

	for (i = 0; i < PORT_USAGE_TBL_SIZE; i++)
		list_head_init(&used_ports[i]);

	trans_seed = rand_crc32c(0x48FA8BC1 ^ rand_crc32c(netcfg.addr));
	return 0;
}
