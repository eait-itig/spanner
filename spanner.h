/* */

/*
 * Copyright (c) 2026 The University of Queensland
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

struct string {
	char	*buf; /* has a trailing nul */
	size_t	 len; /* doesn't count the trailing nul */
};

enum spanner_priv_type {
	PRIV_UID,
	PRIV_GID,
};

struct spanner_priv {
	char			*p_name;
	enum spanner_priv_type	 p_type;
	struct {
		uid_t			 uid;
		gid_t			 gid;
	}			 p_id;
};

struct spanner_iface {
	TAILQ_ENTRY(spanner_iface)
				 i_entry;

	struct spanner_priv	 i_priv;
	char			*i_ifname;
	char			*i_filter;
};

TAILQ_HEAD(spanner_ifaces, spanner_iface);

struct spanner_config {
	struct spanner_ifaces	 c_ifaces;
};

struct spanner_config		*parse_config(const char *);
void				 clear_config(struct spanner_config *);
