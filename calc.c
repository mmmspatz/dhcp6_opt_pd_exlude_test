#include "calc.h"

#include <stdlib.h>
#include <string.h>


#define DHCPV6_OPT_HDR_SIZE 4
#define DHCPV6_OPT_PD_EXCLUDE 67

static int odhcp6v(const struct in6_addr *excluded_prefix, uint8_t delegated_length, uint8_t excluded_length,
				  struct dhcpv6_opt_pd_exclude *dst)
{
	uint8_t ex_len = ((excluded_length - delegated_length - 1) / 8)  + 6;

	uint8_t *ia_pd = (uint8_t *)dst;
	size_t ia_pd_len = 0;

	ia_pd[ia_pd_len++] = 0;
	ia_pd[ia_pd_len++] = DHCPV6_OPT_PD_EXCLUDE;
	ia_pd[ia_pd_len++] = 0;
	ia_pd[ia_pd_len++] = ex_len - DHCPV6_OPT_HDR_SIZE;
	ia_pd[ia_pd_len++] = excluded_length;

	uint32_t excl = ntohl(excluded_prefix->s6_addr32[1]);
	excl >>= (64 - excluded_length);
	excl <<= 8 - ((excluded_length - delegated_length) % 8);

	for (size_t k = ex_len - 5; k > 0; --k, excl >>= 8)
		ia_pd[ia_pd_len + k] = excl & 0xff;

	ia_pd_len += ex_len - 5;

	return 0;
}

typedef unsigned __int128 uint128_t;

int rfc_pseudocode(const struct in6_addr *excluded_prefix, uint8_t delegated_length, uint8_t excluded_length,
				  struct dhcpv6_opt_pd_exclude *dst)
{
	// uint128_t p1; // the delegated IPv6 prefix
	uint128_t p2; // the excluded IPv6 prefix
	uint16_t a;   // the OPTION_IAPREFIX prefix-length
	uint8_t b;    // the excluded IPv6 prefix length
	//uint8_t s;

	// assign pseudocode variables from args
	p2 = ((uint128_t)ntohl(excluded_prefix->s6_addr32[0]) << 96) |
		 ((uint128_t)ntohl(excluded_prefix->s6_addr32[1]) << 64) |
		 ((uint128_t)ntohl(excluded_prefix->s6_addr32[2]) << 32) |
		 ((uint128_t)ntohl(excluded_prefix->s6_addr32[3]) << 0);
	p2 &= ~(( (uint128_t)1 << (128 - excluded_length)) - 1); // zero out trailing bits
	a = delegated_length;
	b = excluded_length;

	// sanity checks

	//s = 128 - a; // size of non-prefix bits
	if (b <= a)
		return -1; // b must be at least a+1
	// if(p1 >> s != p2 >> s) return -1; // p1 and p2 must share a common
	//  prefix of 'a' bits

	// calculate the option content

	uint16_t c  = b - a - 1;   // the IPv6_subnet_ID_length-1 in bits
	uint16_t d  = (c / 8) + 1; // the IPv6_subnet_ID_length in octets
	uint128_t p = p2 << a;     // p is the IPv6 subnet ID that has the
							   // common p1 prefix left-shifted out to
							   // a full octet boundary (trailing bits
							   // are zeroed)

	// populate the option

	uint8_t *id = dst->subnet_id;
	dst->option_len = htons(d + 1);
	dst->prefix_len = b;

	while (d-- > 0) {
		*id++ = p >> 120;
		p <<= 8;
	}

	return 0;
}

static int odhcp6c_fixed(const struct in6_addr *excluded_prefix, uint8_t delegated_length, uint8_t excluded_length,
				  struct dhcpv6_opt_pd_exclude *dst)
{
	uint8_t *ia_pd = (uint8_t *)dst;
	size_t ia_pd_len = 0;

	uint8_t	excl_subnet_id_nbits = excluded_length - delegated_length;
	uint8_t	excl_subnet_id_nbytes = ((excl_subnet_id_nbits - 1) / 8)  + 1;
	uint8_t	excl_opt_len = excl_subnet_id_nbytes + DHCPV6_OPT_HDR_SIZE + 1;

	ia_pd[ia_pd_len++] = 0;
	ia_pd[ia_pd_len++] = DHCPV6_OPT_PD_EXCLUDE;
	ia_pd[ia_pd_len++] = 0;
	ia_pd[ia_pd_len++] = excl_opt_len - DHCPV6_OPT_HDR_SIZE;
	ia_pd[ia_pd_len++] = excluded_length;

	uint64_t excluded_bits =	((uint64_t)ntohl(excluded_prefix->s6_addr32[1]) << 32) |
								((uint64_t)ntohl(excluded_prefix->s6_addr32[2]));
	excluded_bits >>= (96 - excluded_length); /* Shift out host id bits */
	excluded_bits <<= (64 - excl_subnet_id_nbits); /* Left align subnet id */

	for (size_t k = 0; k < excl_subnet_id_nbytes; ++k) {
		ia_pd[ia_pd_len++] = excluded_bits >> 56;
		excluded_bits <<= 8;
	}

	return 0;
}


// Correct definitions to match declarations in calc.h
dhcpv6_pd_exclude_calc_fn dhcpv6_pd_exclude_calc_fns[] = {
	// odhcp6v,
	odhcp6c_fixed,  
	rfc_pseudocode,
	NULL
};

const char *dhcpv6_pd_exclude_calc_fn_names[] = {
	// "odhcp6v",
	"odhcp6c_fixed",
	"rfc_pseudocode",
	NULL
};

int dhcpv6_pd_exclude_decode_subnet_id(const struct dhcpv6_opt_pd_exclude *src,
									   uint8_t delegated_length,
									   struct in6_addr *prefix)
{

	uint8_t *sdata = (uint8_t *)&src->prefix_len;
	uint16_t slen = ntohs(src->option_len);
	
	/*	RFC 6603 §4.2 Prefix Exclude option */
	uint8_t exclude_length = sdata[0];
	uint8_t *excl_subnet_id = &sdata[1];
	if (exclude_length > 96)
		exclude_length = 96;

	if (delegated_length < 32 || exclude_length <= delegated_length) {
		return -1;
	}

	uint8_t excl_subnet_id_nbits = exclude_length - delegated_length;
	uint8_t excl_subnet_id_nbytes = ((excl_subnet_id_nbits - 1) / 8) + 1;
	if((excl_subnet_id + excl_subnet_id_nbytes) > (sdata + slen)) {
		return -1;
	}

	uint64_t excluded_bits = 0;
	for(size_t i = 0; i < excl_subnet_id_nbytes; i++)
		excluded_bits = (excluded_bits << 8) | excl_subnet_id[i];
	excluded_bits >>= (8 * excl_subnet_id_nbytes) - excl_subnet_id_nbits; /* Right align subnet id */
	excluded_bits <<= (96 - exclude_length); /* Zero pad to match prefix length */


	prefix->s6_addr32[1] |= htonl((uint32_t) (excluded_bits >> 32));
	prefix->s6_addr32[2] |= htonl((uint32_t) excluded_bits);

	return 0;
}

int odhcpd_bmemcmp(const void *av, const void *bv, size_t bits)
{
	const uint8_t *a = av, *b = bv;
	size_t bytes = bits / 8;
	bits %= 8;

	int res = memcmp(a, b, bytes);
	if (res == 0 && bits > 0)
		res = (a[bytes] >> (8 - bits)) - (b[bytes] >> (8 - bits));

	return res;
}

void odhcpd_bmemcpy(void *av, const void *bv, size_t bits)
{
	uint8_t *a = av;
	const uint8_t *b = bv;

	size_t bytes = bits / 8;
	bits %= 8;
	memcpy(a, b, bytes);

	if (bits > 0) {
		uint8_t mask = (1 << (8 - bits)) - 1;
		a[bytes] = (a[bytes] & mask) | ((~mask) & b[bytes]);
	}
}

