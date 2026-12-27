/*
 *  pep-dna/kmodule/utils.h: PEP-DNA TCP related utilities header
 *
 *  Copyright (C) 2025  Kristjon Ciko <kristjoc@ifi.uio.no>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef _PEPDNA_TCP_UTILS_H
#define _PEPDNA_TCP_UTILS_H

#include <linux/version.h>  /* included for KERNEL_VERSION */
#include <linux/types.h>    /* included for unsigned int     */
#include <linux/net.h>	    /* included for struct socket    */
#include <linux/in.h>	    /* included for struct in_addr   */
#include <net/sock.h>	    /* included for struct sock      */

#ifndef timer_container_of
#define timer_container_of(var, callback_timer, timer_fieldname) \
	from_timer(var, callback_timer, timer_fieldname)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define pepdna_sockaddr struct sockaddr_unsized
#else
#define pepdna_sockaddr struct sockaddr
#endif

/* Socket receive buffer sizes */
#define RCVBUF_MIN 8*1024*1024 /* 8388608 */
#define RCVBUF_DEF 8*1024*1024 /* 8388608 */
#define RCVBUF_MAX 8*1024*1024 /* 8388608 */

/* Socket send buffer sizes */
#define SNDBUF_MIN 8*1024*1024 /* 8388608 */
#define SNDBUF_DEF 8*1024*1024 /* 8388608 */
#define SNDBUF_MAX 8*1024*1024 /* 8388608 */

/* timeout for wait_to_send after -EAGAIN */
#define TCP_WAIT_TO_SEND_MS 1

int  pepdna_sock_write(struct socket *, unsigned char *, size_t);
void pepdna_tcp_nodelayedack(struct socket *);
void pepdna_ip_transparent(struct socket *);
void pepdna_set_mark(struct socket *, u32);
void pepdna_tcp_nonagle(struct socket *);
void pepdna_set_bufsize(struct socket *);
u32  pepdna_get_id_from_sock(struct socket *);
void pepdna_inet_ntoa(char *, size_t, const struct in_addr *);
void pepdna_log_syn(__be32, __be16);

#endif /* _PEPDNA_TCP_UTILS_H */
