/*
 * control.h - the control interface for the I/O kernel
 */

#pragma once

#include <sys/types.h>

#include <base/atomic.h>
#include <base/bitmap.h>
#include <base/limits.h>
#include <base/pci.h>
#include <iokernel/shm.h>
#include <net/ethernet.h>

/*
 * WARNING: If you make any changes that impact the layout of
 * struct control_hdr, please increment the version number!
 */

#define CONTROL_HDR_VERSION 15

/* Multi-core DPDK SoftNIC constants */
#define IOK_MC_MAX_WORKERS		8
#define IOK_MC_RX_SLOT_SIZE		2048
#define IOK_MC_RX_DATA_OFFSET		128
#define IOK_MC_RX_SLOTS_PER_WORKER	8192
#define IOK_MC_UDP_HINT_BITS		9
#define IOK_MC_UDP_HINT_SIZE		(1U << IOK_MC_UDP_HINT_BITS)
#define IOK_MC_UDP_HINT_MASK		(IOK_MC_UDP_HINT_SIZE - 1U)
#define IOK_MC_UDP_HINT_NO_KT		0xffU
#define IOK_MC_UDP_HINT_PACK(port, nr, kt) \
	(((uint32_t)(uint16_t)(port)) | (((uint32_t)(uint8_t)(nr)) << 16) | (((uint32_t)(uint8_t)(kt)) << 24))
#define IOK_MC_UDP_HINT_PORT(v)		((uint16_t)((v) & 0xffffU))
#define IOK_MC_UDP_HINT_NR(v)		((uint8_t)(((v) >> 16) & 0xffU))
#define IOK_MC_UDP_HINT_KT(v)		((uint8_t)(((v) >> 24) & 0xffU))

/* Deterministic 4-tuple hash shared by IOKernel and Runtime for SO_REUSEPORT
 * socket/kthread alignment (host byte order inputs, lowbias32 permutation). */
static inline uint32_t iok_mc_reuseport_hash(uint32_t sip, uint16_t sport,
					     uint32_t dip, uint16_t dport)
{
	uint32_t h = sip ^ (dip * 2654435761U) ^
		     ((uint32_t)sport << 16) ^ (uint32_t)dport;
	h ^= h >> 16;
	h *= 0x7feb352dU;
	h ^= h >> 15;
	h *= 0x846ca68bU;
	h ^= h >> 16;
	return h;
}

/* The abstract namespace path for the control socket. */
#define CONTROL_SOCK_PATH	"/run/iokernel.sock"

/* describes a queue */
struct q_ptrs {
	uint32_t		rxq_wb; /* must be first */
	uint32_t		rq_head;
	uint32_t		rq_tail;
	uint32_t		directpath_rx_tail;
	uint64_t		next_timer_tsc;
	uint32_t		storage_tail;
	uint32_t		pad1;
	uint64_t		oldest_tsc;
	uint64_t		rcu_gen;
	uint64_t		run_start_tsc;
	uint64_t		directpath_strides_consumed;

	/* second cache line contains information written by the scheduler */
	uint64_t		curr_grant_gen;
	uint64_t		cede_gen;
	uint64_t		yield_rcu_gen;
	uint64_t		park_gen;
	uint64_t		pad3[4];
};

BUILD_ASSERT(sizeof(struct q_ptrs) == 2 * CACHE_LINE_SIZE);
BUILD_ASSERT(offsetof(struct q_ptrs, curr_grant_gen) % CACHE_LINE_SIZE == 0);

struct congestion_info {
	float			load;
	uint64_t		delay_us;
};

struct runtime_info {
	struct congestion_info congestion;
	uint64_t directpath_strides_posted;
	atomic64_t directpath_strides_consumed;
	/* M_poll(p): bitmask of worker rxq slots this runtime must poll */
	uint64_t rx_poll_worker_mask __aligned(CACHE_LINE_SIZE);
	/* Number of currently bound UDP sockets in this runtime */
	uint32_t udp_active_sockets;
	/* Lock-free per-UDP-port socket affinity table: packed (port | nr<<16 | kt<<24) */
	uint32_t udp_port_hints[IOK_MC_UDP_HINT_SIZE] __aligned(CACHE_LINE_SIZE);
};

enum {
	HWQ_INVALID = 0,
	HWQ_MLX5,
	HWQ_MLX5_QSTEER,
	HWQ_SPDK_NVME,
	NR_HWQ,
};

struct hardware_queue_spec {
	shmptr_t		descriptor_table;
	shmptr_t		consumer_idx;
	uint32_t		descriptor_log_size;
	uint32_t		nr_descriptors;
	uint32_t		parity_byte_offset;
	uint32_t		parity_bit_mask;
	uint32_t		hwq_type;
};

/* describes a runtime kernel thread */
struct thread_spec {
	struct queue_spec	rxq[IOK_MC_MAX_WORKERS];
	struct queue_spec	txpktq;
	struct queue_spec	txcmdq[IOK_MC_MAX_WORKERS];
	shmptr_t		q_ptrs;
	pid_t			tid;
	int32_t			park_efd;

	struct hardware_queue_spec	direct_rxq;
	struct hardware_queue_spec	storage_hwq;
};

enum {
	SCHED_PRIO_LC = 0, /* high priority, latency-critical task */
	SCHED_PRIO_BE,     /* low priority, best-effort task */
};

/* describes scheduler options */
struct sched_spec {
	unsigned int		priority;
	unsigned int		max_cores;
	unsigned int		guaranteed_cores;
	unsigned int		preferred_socket;
	uint64_t		qdelay_us;
	uint64_t		ht_punish_us;
	uint64_t		quantum_us;
};

#define CONTROL_HDR_MAGIC	0x696f6b3a /* "iok:" */

enum {
	DIRECTPATH_REQUEST_NONE = 0,
	DIRECTPATH_REQUEST_REGULAR = 1,
	DIRECTPATH_REQUEST_STRIDED_RMP = 2,
};

/* the main control header */
struct control_hdr {
	unsigned int		version_no;
	unsigned int		magic;
	unsigned int		thread_count;
	unsigned int		request_directpath_queues;
	unsigned long		egress_buf_count;
	shmptr_t		runtime_info;
	uint32_t		ip_addr;
	struct sched_spec	sched_cfg;
	shmptr_t		thread_specs;
	size_t			shared_reg_page_size;
	unsigned int		mc_worker_slots;
	shmptr_t		ingress_buf;
	size_t			ingress_buf_len;
};

/* information shared from iokernel to all runtimes */
struct iokernel_info {
	DEFINE_BITMAP(managed_cores, NCPU);
	unsigned char		rss_key[52];
	size_t			rss_key_len;
	struct pci_addr		directpath_pci;
	int			cycles_per_us;
	struct eth_addr		host_mac;
	bool			external_directpath_enabled;
	bool			external_directpath_rmp;
	bool			transparent_hugepages;
	bool			no_tx_offloads;
	uint8_t			min_pkt_size;
	uint16_t		mc_max_workers;
	bool			mc_copy_forward;
	int32_t			mc_numa_node;
};

BUILD_ASSERT(sizeof(struct iokernel_info) <= IOKERNEL_INFO_SIZE);
