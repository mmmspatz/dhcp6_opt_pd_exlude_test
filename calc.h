#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

struct dhcpv6_opt_pd_exclude {
    uint8_t option_code[2]; // OPTION_PD_EXCLUDE = 256
    uint16_t option_len;  // Length of the option data
    uint8_t prefix_len;
    uint8_t subnet_id[16]; // Max size
};

/* compare the leading bits of two addresses */
int odhcpd_bmemcmp(const void *av, const void *bv, size_t bits);
/* copy the leading bits of one address to another */
void odhcpd_bmemcpy(void *av, const void *bv, size_t bits);

/*
 * Compute the PD Exclude payload bytes (RFC 6603) for a given prefix.
 * Emits only the prefix-extension bits (exclusion_length - base_length),
 * left-aligned within the first byte of the payload.
 *
 * address:       Full IPv6 address of including the excluded prefix and possibly host id bits
 * base_length:      Base delegated prefix length (>= 32)
 * exclusion_length: Excluded sub-prefix length (<= 64, > base_length)
 * dst:               Output buffer for the PD Exclude option
 * 
 * Returns: 0 on success or negative on error.
 */
 typedef int (*dhcpv6_pd_exclude_calc_fn)(const struct in6_addr *address,  uint8_t delegated_length, uint8_t excluded_length,struct dhcpv6_opt_pd_exclude *dst);

extern dhcpv6_pd_exclude_calc_fn dhcpv6_pd_exclude_calc_fns[];
extern const char *dhcpv6_pd_exclude_calc_fn_names[];

/*
 * Decode the PD Exclude subnet_id bytes into a host-order subnet-id value.
 *
 * src:               Parsed OPTION_PD_EXCLUDE structure
 * delegated_length:  OPTION_IAPREFIX prefix-length (base delegated length)
 * prefix:           Input delegated prefix, output excluded prefix with subnet-id bits set
 *
 * The subnet-id is defined as (excluded_length - delegated_length) bits.
 * Returns 0 on success or negative on error.
 */
int dhcpv6_pd_exclude_decode_subnet_id(const struct dhcpv6_opt_pd_exclude *src,
                                       uint8_t delegated_length,
                                       struct in6_addr *prefix);