/*
 *	pep-dna/kmodule/rina.c: PEP-DNA RINA support
 *
 *	Copyright (C) 2025	Kristjon Ciko <kristjoc@ifi.uio.no>
 *
 *	This program is free software: you can redistribute it and/or modify
 *	it under the terms of the GNU General Public License as published by
 *	the Free Software Foundation, either version 3 of the License, or
 *	(at your option) any later version.
 *
 *	This program is distributed in the hope that it will be useful,
 *	but WITHOUT ANY WARRANTY; without even the implied warranty of
 *	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *	GNU General Public License for more details.
 *
 *	You should have received a copy of the GNU General Public License
 *	along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifdef CONFIG_PEPDNA_RINA
#include "rina.h"
#include "core.h"
#include "connection.h"
#include "netlink.h"
#include "tcp_utils.h"
#include "hash.h"

#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
#include <linux/signal.h>
#else
#include <linux/sched/signal.h>
#endif

#ifdef CONFIG_PEPDNA_LOCAL_SENDER
#include <net/ip.h>
#endif


void rina_zombie_timeout(struct timer_list *t)
{
	struct pepcon *con = timer_container_of(con, t, zombie_timer);

	/* Ask userspace fallocator to dealloc. the flow */
	pepdna_nl_sendmsg(0, 0, 0, 0, con->id, atomic_read(&con->port_id),
			  PEPDNA_NL_MSG_DEALLOC);

	atomic_set(&con->port_id, 0);

	put_con(con);
}


/**
 * flow_is_ok() - Check if an IPCP flow is valid for processing
 * @flow: The IPCP flow to check.
 *
 * Return: True if the flow is non-NULL, has workqueues, and is in a
 * valid state (%PORT_STATE_ALLOCATED or %PORT_STATE_DISABLED).
 */
static bool flow_is_ok(struct ipcp_flow *flow)
{
	return flow && flow->wqs &&
	       (flow->state == PORT_STATE_ALLOCATED ||
		flow->state == PORT_STATE_DISABLED);
}


/**
 * pepdna_wait_for_sdu() - Wait for data on the RINA flow
 * @flow: The IPCP flow to wait on.
 *
 * This function waits until there is an SDU available to read from the
 * specified IPCP flow or until a timeout occurs. It also handles flow
 * shutdown and signal interruptions.
 *
 * Return: A positive value if data is available, 0 on timeout,
 * -ESHUTDOWN if the flow is shut down
 * -ERESTARTSYS if interrupted by a signal.
 */
static long pepdna_wait_for_sdu(struct ipcp_flow *flow)
{
	DEFINE_WAIT(wait);
	signed long timeo = (signed long)usecs_to_jiffies(FLOW_POLL_TIMEOUT);

	/* Increment readers counter - we're using this flow */
	atomic_inc(&flow->readers);

	for (;;) {
		/* Check if flow is valid before sleeping */
		if (!flow_is_ok(flow)) {
			timeo = -ESHUTDOWN;
			break;
		}

		prepare_to_wait(&flow->wqs->read_wqueue, &wait,
				TASK_INTERRUPTIBLE);

		/* Check if there is data to read */
		if (!rfifo_is_empty(flow->sdu_ready))
			break;

		/* Timeout */
		if (!timeo)
			break;

		/* Signal received */
		if (signal_pending(current)) {
			timeo = -ERESTARTSYS;
			break;
		}

		/* schedule() */
		timeo = schedule_timeout(timeo);
	}

	if (flow_is_ok(flow))
		finish_wait(&flow->wqs->read_wqueue, &wait);
	atomic_dec(&flow->readers);

	return timeo;
}


/*
 * Send DUs over a RINA flow
 * ------------------------------------------------------------------------- */
static int pepdna_flow_write(struct ipcp_flow *flow, int pid, unsigned char *buf,
			     size_t len)
{
	struct ipcp_instance *ipcp = NULL;
	struct du *du		   = NULL;
	size_t left		   = len;
	size_t max_du_size	   = 0;
	size_t copylen		   = 0;
	size_t sent		   = 0;
	int rc			   = 0;

	if (!flow) {
		pep_err("No flow bound to port_id %d", pid);
		return -EBADF;
	}

	if (flow->state < 0) {
		pep_err("Flow with port_id %d is already deallocated", pid);
		return -ESHUTDOWN;
	}

	ipcp = flow->ipc_process;

	max_du_size = ipcp->ops->max_sdu_size(ipcp->data);

	while (left) {
		copylen = min(left, max_du_size);
		du = du_create(copylen);
		if (!du) {
			rc = -ENOMEM;
			goto out;
		}

		memcpy(du_buffer(du), buf + sent, copylen);

		if (ipcp->ops->du_write(ipcp->data, pid, du, false)) {
			pep_err("Couldn't write SDU to port_id %d", pid);
			rc = -EIO;
			goto out;
		}

		left -= copylen;
		sent += copylen;
	}
out:
		return sent ? sent : rc;
}


void pepdna_rina_flow_alloc(struct work_struct *work)
{
	struct pepcon *con = container_of(work, struct pepcon, connect_work);
	int rc = 0;

	/* Asking fallocator.client to initiate (1) a RINA flow allocation */
	rc = pepdna_nl_sendmsg(con->syn.saddr, con->syn.source,
			       con->syn.daddr, con->syn.dest,
			       con->id, atomic_read(&con->port_id),
			       PEPDNA_NL_MSG_ALLOC);
	if (rc < 0) {
		pep_err("Failed to notify fallocator to allocate a flow");

		// Remove from hash table first (very important!)
		hash_del(&con->hlist);
		close_con(con);
		put_con(con);  // Release initial allocation reference
	}
}


/*
 * Check if flow has already a valid port-id and a !NULL flow
 * ------------------------------------------------------------------------- */
bool flow_is_ready(struct pepcon *con)
{
	struct ipcp_flow *flow = kfa_flow_find_by_pid(kipcm_kfa(default_kipcm),
						      atomic_read(&con->port_id));
	if (flow) {
		pep_dbg("RINA flow with port_id %d is now ready",
			atomic_read(&con->port_id));
		con->flow = flow;
		con->flow->state = PORT_STATE_ALLOCATED;
	} else {
		pep_dbg("RINA flow with port_id %d is not ready yet",
			atomic_read(&con->port_id));
	}

	return flow && atomic_read(&con->port_id);
}


/*
 * Allocate wqs for the flow
 * ------------------------------------------------------------------------- */
static int pepdna_flow_set_iowqs(struct ipcp_flow *flow)
{
	struct iowaitqs *wqs = rkzalloc(sizeof(struct iowaitqs), GFP_KERNEL);
	if (!wqs)
		return -ENOMEM;

	init_waitqueue_head(&wqs->read_wqueue);
	init_waitqueue_head(&wqs->write_wqueue);

	flow->wqs = wqs;

	return 0;
}

/*
 * Forward data from RINA flow to TCP socket
 * ------------------------------------------------------------------------- */
static int pepdna_con_rina2i_fwd(struct pepcon *con)
{
	struct kfa *kfa	     = kipcm_kfa(default_kipcm);
	struct socket *lsock = con->lsock;
	struct du *du        = NULL;
	int port_id	     = atomic_read(&con->port_id);
	bool blocking	     = false; /* Don't block while reading from the flow */
	signed long timeo    = 0;
	int rx = 0, tx       = 0;

	IRQ_BARRIER;

	while (rconnected(con)) {
		timeo = pepdna_wait_for_sdu(con->flow);
		if (timeo > 0)
			break;
		if (timeo == -ERESTARTSYS || timeo == -ESHUTDOWN || timeo == -EINTR)
			return -1;
	}

	/* Check if we exited because connection closed */
	if (!rconnected(con)) {
		pep_dbg("Outbound connection closed while waiting for SDU");
		return -ENOTCONN;
	}

	rx = kfa_flow_du_read(kfa, port_id, &du, MAX_SDU_SIZE, blocking);
	if (rx <= 0) {
		pep_dbg("kfa_flow_du_read %d", rx);
		return rx;
	}

	if (!is_du_ok(du))
		return -EIO;

	tx = pepdna_sock_write(lsock, du_buffer(du), rx);
	if (tx < 0) {
		pep_dbg("Failed to forward %d bytes from flow to socket",
			rx);
		rx = -1;
	}

	du_destroy(du);
	return rx;
}

/*
 * Forward data from TCP socket to RINA flow
 * ------------------------------------------------------------------------- */
static int pepdna_con_i2rina_fwd(struct pepcon *con, struct socket *from,
				 struct ipcp_flow *to)
{
	int rx, tx, pid = atomic_read(&con->port_id);
	struct msghdr msg;
	struct kvec vec;

	vec.iov_base  = con->rx_buff;
	vec.iov_len   = PEPDNA_RXBUF_SIZE;
	msg.msg_flags = MSG_DONTWAIT;

	pep_dbg("Receiving from socket, max size: %zu", vec.iov_len);

	rx = kernel_recvmsg(from, &msg, &vec, 1, vec.iov_len, MSG_DONTWAIT);
	if (likely(rx > 0)) {
		pep_dbg("Received %d bytes from TCP socket", rx);

		tx = pepdna_flow_write(to, pid, con->rx_buff, rx);
		if (tx < 0) {
			pep_err("Failed to forward %d bytes to flow %d", rx, pid);
			return tx;
		}

		pep_dbg("Forwarded %d bytes to RINA flow %d", tx, pid);

	}

	return rx;
}

/*
 * Netlink callback for RINA2TCP mode
 * ------------------------------------------------------------------------- */
void nl_r2i_callback(struct nl_msg *nlmsg)
{
	struct pepcon *con = NULL;
	struct synhdr *syn  = NULL;
	u32 id;

	if (nlmsg->alloc) {
		syn = (struct synhdr *)kzalloc(sizeof(struct synhdr), GFP_ATOMIC);
		if (IS_ERR(syn)) {
			pep_err("Failed to kzallocate synhdr");
			return;
		}
		syn->saddr  = cpu_to_be32(nlmsg->saddr);
		syn->source = cpu_to_be16(nlmsg->source);
		syn->daddr  = cpu_to_be32(nlmsg->daddr);
		syn->dest   = cpu_to_be16(nlmsg->dest);

		id = pepdna_hash32_rjenkins1_2(syn->saddr, syn->source);
		con = init_con(syn, NULL, id, 0ull, nlmsg->port_id);
		if (!con)
			pep_err("init_con");

		kfree(syn);
	} else {
		con = find_con(nlmsg->id);
		if (!con) {
			pep_err("Connection was removed from Hash Table");
			return;
		}

		if (flow_is_ready(con)) {
			/* At this point, RINA flow is allocated. */
			pep_dbg("RINA flow for conn id %u is ready", id);

			WRITE_ONCE(con->rflag, true);
			if (!con->flow->wqs)
				pepdna_flow_set_iowqs(con->flow);

			if (!lconnected(con)) {
				pep_err("Left TCP socket is not connected");
				return;
			}

			get_con(con);
			if (!queue_work(con->srv->out2in_wq, &con->out2in_work)) {
				pep_err("out2in_work was already on a queue");
				put_con(con);
				return;
			}
			/* Wake up 'left' socket */
			if (con->lsock && con->lsock->sk)
				con->lsock->sk->sk_data_ready(con->lsock->sk);
		}
	}
}


/*
 * Netlink callback for TCP2RINA mode
 * ------------------------------------------------------------------------- */
void nl_i2r_callback(struct nl_msg *nlmsg)
{
	u32 id = nlmsg->id;
	struct pepcon *con = find_con(id);

	if (!con) {
		pep_err("conn id %u not found in Hash table", id);
		return;
	}
	atomic_set(&con->port_id, nlmsg->port_id);

	if (flow_is_ready(con)) {
		WRITE_ONCE(con->rflag, true);

		if (!con->flow->wqs)
			pepdna_flow_set_iowqs(con->flow);

		/* At this point, RINA flow is allocated. Reinject SYN in back
		 * in the stack so that the left TCP connection can be
		 * established There is no need to set callbacks here for the
		 * left socket as pepdna_tcp_accept() will take care of it.
		 */
		pep_dbg("Ready RINA flow for conn id %u, reinjecting SYN",
			id);
#ifndef CONFIG_PEPDNA_LOCAL_SENDER
		netif_receive_skb(con->skb);
#else
		ip_local_out(sock_net(con->srv->listener->sk),
			     con->srv->listener->sk,
			     con->skb);
#endif
	}
}

/*
 * TCP2RINA
 * Forward traffic from INTERNET to RINA
 * ------------------------------------------------------------------------- */
void pepdna_con_i2r_work(struct work_struct *work)
{
	struct pepcon *con = container_of(work, struct pepcon, in2out_work);
	int rc = 0, pid = atomic_read(&con->port_id);

	while (lconnected(con)) {
		rc = pepdna_con_i2rina_fwd(con, con->lsock, con->flow);
		if (rc > 0)
			continue;

		if (rc == -EAGAIN) //FIXME Handle -EAGAIN flood
			break;

		/* rc <= 0 => Clean shutdown */
		/* TCP socket was closed by local app. */
		/* Send an EOF marker to the peer proxy and exit this thread. */
		/* Flow will be deallocated by the peer when it reads EOF. */
		pepdna_flow_write(con->flow, pid, con->rx_buff, 0);

		close_con(con);
	}
	put_con(con);
}


/*
 * RINA2TCP
 * Forward traffic from RINA to INTERNET
 * ------------------------------------------------------------------------- */
void pepdna_con_r2i_work(struct work_struct *work)
{
	struct pepcon *con = container_of(work, struct pepcon, out2in_work);
	int rc = 0;

	while (rconnected(con)) {
		rc = pepdna_con_rina2i_fwd(con);
		if (rc > 0 || rc == -EAGAIN)
			continue;

		pep_dbg("EOF (%d) detected in RINA flow => Closing conns", rc);

		close_con(con);
	}
	put_con(con);
}
#endif
