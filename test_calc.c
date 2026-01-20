#include "unity.h"
#include "calc.h"
#include <stdio.h>
#include <string.h>

// Test case structure
struct test_case {
    const char *testcase_name;
    struct in6_addr address;
    uint8_t delegated_length;
    uint8_t excluded_length;
    uint8_t expected_subnet_id[16];
    int expected_length;
};

// Example test cases
static struct test_case test_cases[] = {
    {
        .testcase_name = "RFC6603 sec. 4.2 Example",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef}
        },
        .delegated_length = 59,
        .excluded_length = 64,
        .expected_subnet_id = {0x78},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 2",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xee}
        },
        .delegated_length = 63,
        .excluded_length = 64,
        .expected_subnet_id = {0x00},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 3",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef}
        },
        .delegated_length = 63,
        .excluded_length = 64,
        .expected_subnet_id = {0x80},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 5",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xfe}
        },
        .delegated_length = 59,
        .excluded_length = 64,
        .expected_subnet_id = {0xf0},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 6",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xff}
        },
        .delegated_length = 59,
        .excluded_length = 64,
        .expected_subnet_id = {0xf8},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 7",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef}
        },
        .delegated_length = 32,
        .excluded_length = 64,
        .expected_subnet_id = {0xde, 0xad, 0xbe, 0xef},
        .expected_length = 4
    },
    {
        .testcase_name = "Test 8",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef}
        },
        .delegated_length = 32,
        .excluded_length = 33,
        .expected_subnet_id = {0x80},
        .expected_length = 1
    },
    {
        .testcase_name = "Test 9",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0xfa, 0xce, 0xfe, 0xed}
        },
        .delegated_length = 32,
        .excluded_length = 96,
        .expected_subnet_id = {0xde, 0xad, 0xbe, 0xef, 0xfa, 0xce, 0xfe, 0xed},
        .expected_length = 8
    },
    {
        .testcase_name = "Test 10",
        .address = {
        .s6_addr = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef, 0xfa, 0xce, 0xfe, 0xed}
        },
        .delegated_length = 64,
        .excluded_length = 96,
        .expected_subnet_id = {0xfa, 0xce, 0xfe, 0xed},
        .expected_length = 4
    }
};

   

// Helper function to print IPv6 address
void print_ipv6_address(const struct in6_addr *addr)
{
    char str[INET6_ADDRSTRLEN];
    if (inet_ntop(AF_INET6, addr, str, sizeof(str)) == NULL) {
        perror("inet_ntop");
        return;
    }
    printf("%s", str);
}

void print_subnet_id(const uint8_t subnet_id[16], size_t length)
{
    printf("Subnet ID: ");
    for (size_t i = 0; i < length; i++) {
        printf("%02x", subnet_id[i]);
        if (i < length - 1) {
            printf(":");
        }
    }
    printf("\n");
}

// Globals to select implementation and test case for a single-runner test
static size_t g_impl_index = 0;
static size_t g_case_index = 0;

static void run_single_case(void)
{
    const struct test_case *tc = &test_cases[g_case_index];
    struct dhcpv6_opt_pd_exclude opt = {0};
    int ret = dhcpv6_pd_exclude_calc_fns[g_impl_index](
        &tc->address,
        tc->delegated_length,
        tc->excluded_length,
        &opt
    );

    size_t length = ntohs(opt.option_len) - 1; // Exclude prefix_len byte

    print_subnet_id(opt.subnet_id, 4);

    TEST_ASSERT_EQUAL(ret, 0);
    TEST_ASSERT_EQUAL(tc->expected_length, length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(
        tc->expected_subnet_id,
        opt.subnet_id,
        tc->expected_length
    );


    // Verify decode of subnet_id back to numeric value
    struct in6_addr delegated_prefix = {0};
    odhcpd_bmemcpy(&delegated_prefix.s6_addr, &tc->address.s6_addr, tc->delegated_length);
    TEST_ASSERT_EQUAL(0, dhcpv6_pd_exclude_decode_subnet_id(&opt, tc->delegated_length, &delegated_prefix));
    struct in6_addr expected_excluded_prefix = {0};
    odhcpd_bmemcpy(&expected_excluded_prefix.s6_addr, &tc->address.s6_addr, tc->excluded_length);
    printf("Expected excluded prefix: ");
    print_ipv6_address(&expected_excluded_prefix);
    printf("\nDecoded excluded prefix:  ");
    print_ipv6_address(&delegated_prefix);
    printf("\n");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(
        &expected_excluded_prefix.s6_addr,
        &delegated_prefix.s6_addr,
        sizeof(delegated_prefix.s6_addr)
    );    
    
}

// Add empty setUp and tearDown functions to satisfy Unity framework
void setUp(void) {
    // Empty setup function
}

void tearDown(void) {
    // Empty teardown function
}

int main(void) {
    UNITY_BEGIN();

    for (size_t i = 0; dhcpv6_pd_exclude_calc_fns[i] != NULL; i++) {
        for (size_t j = 0; j < sizeof(test_cases) / sizeof(test_cases[0]); j++) {
            g_impl_index = i;
            g_case_index = j;

            char name[256];
            snprintf(name, sizeof(name), "%s :: %s",
                     dhcpv6_pd_exclude_calc_fn_names[i],
                     test_cases[j].testcase_name);

            UnityDefaultTestRun(run_single_case, name, __LINE__);
        }
    }

    return UNITY_END();
}