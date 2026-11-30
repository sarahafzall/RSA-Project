#include <iostream>
#include <cassert>
#include "rsa.h"
using namespace std;




int main() {

    // B0 
    assert(mul_mod(7, 8, 5) == 1);
    assert(mul_mod(0, 99, 7) == 0);
    assert(mul_mod(123456789012ULL, 987654321098ULL, 1000036000099ULL) == 813538246183ULL);

    assert(mul_mod(0, 0, 5) == 0);
    assert(mul_mod(5, 5, 1) == 0);                 // m = 1
    assert(mul_mod(12, 15, 7) == 5);               // a, b >= m
    uint64 big = (1ULL << 63) - 25;                // near 2^63
    assert(mul_mod(big - 1, big - 1, big) == 1);   // (-1)(-1) = 1
    assert(mul_mod(big - 1, 2, big) == big - 2);


    // B1 
    assert(mod_exp(3, 644, 645) == 36);
    assert(mod_exp(1819, 13, 2537) == 2081);
    assert(mod_exp(5, 0, 7) == 1);
    assert(mod_exp(2, 1000000000ULL, 1000000007ULL) == 140625001ULL);

    assert(mod_exp(5, 3, 1) == 0);                 // m = 1
    assert(mod_exp(0, 5, 7) == 0);                 // b = 0
    assert(mod_exp(10, 3, 7) == 6);                // b >= m
    assert(mod_exp(0, 0, 7) == 1);                 // n = 0
    assert(mod_exp(big - 1, 3, big) == big - 1);   // (-1)^3

    //B2
    assert(gcd(252, 198) == 18);
    assert(gcd(13, 2436) == 1);
    assert(gcd(17, 0) == 17);

    assert(gcd(0, 17) == 17);
    assert(gcd(0, 0) == 0);
    assert(gcd(12, 12) == 12);
    assert(gcd(18, 252) == 18);                    // a < b
    assert(gcd(1000036000099ULL, 1000003ULL) == 1000003ULL);

    // B3 
    long long s, t;
    long long g = extended_gcd(252, 198, s, t);
    assert(g == 18 && s == 4 && t == -5); // 18 = 4*252 - 5*198
    g = extended_gcd(4620, 101, s, t);
    assert(g == 1 && s == -35 && t == 1601);

    g = extended_gcd(17, 0, s, t);
    assert(g == 17 && s == 1 && t == 0);           // b = 0
    for (long long a = 0; a <= 60; a++) {
        for (long long b = 0; b <= 60; b++) {
            g = extended_gcd(a, b, s, t);
            assert(g == (long long)gcd(a, b));
            assert(s * a + t * b == g);
        }
    }

    //B4
    assert(mod_inverse(3, 7) == 5);
    assert(mod_inverse(101, 4620) == 1601);
    assert(mod_inverse(13, 2436) == 937);

    assert(mod_inverse(43, 600) == 307);           // negative s handled
    assert(mod_inverse(10, 7) == 5);               // a > m
    bool threw = false;
    try { mod_inverse(2, 6); }
    catch (const std::invalid_argument&) { threw = true; }
    assert(threw);

    //B5
    assert(is_prime(2) && is_prime(2539) && is_prime(1000003));
    assert(!is_prime(0) && !is_prime(1) && !is_prime(2537) && !is_prime(561));

    assert(!is_prime(49));
    assert(is_prime(999999999989ULL));             // largest prime below 10^12
    assert(!is_prime(1000036000099ULL));

    // B6 
    uint64 n, d;
    generate_keys(43, 59, 13, n, d);
    assert(n == 2537 && d == 937);
    // Each of these calls must throw std::invalid_argument:
    threw = false;
    try { generate_keys(42, 59, 13, n, d); } // 42 is not prime
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try { generate_keys(13, 59, 42, n, d); } // 42 is not prime
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try { generate_keys(43, 43, 13, n, d); }// p == q
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try { generate_keys(43, 59, 2, n, d); } // gcd(2, 2436) = 2
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try { generate_keys(43, 59, 1, n, d); } //e<=1
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try { generate_keys(43, 59, 2436, n, d); } //e>=phi
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    //B7
    assert(encrypt(1819, 2537, 13) == 2081);
    assert(encrypt(1415, 2537, 13) == 2182);
    assert(decrypt(981, 2537, 937) == 704);
    assert(decrypt(461, 2537, 937) == 1115);

    //B8

    assert(block_size(2537) == 2);
    assert(block_size(26) == 1);
    assert(block_size(2525) == 1);                       // 2525 is not < 2525
    assert(block_size(2526) == 2);
    assert(block_size(1000036000099ULL) == 6);
    assert(block_size((1ULL << 63) - 25) == 9);          // cap at 9
    threw = false;
    try { block_size(25); }     //n<=25
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);


    assert(encrypt_text("STOP", 2537, 13) == "2081 2182");
    assert(encrypt_text("Stop!", 2537, 13) == "2081 2182");
    assert(encrypt_text("abc", 2537, 13) == "0001 0027"); // padded to ABCX
    assert(decrypt_text("0981 0461", 2537, 937) == "HELP");
    assert(decrypt_text(encrypt_text("DISCRETE", 2537, 13), 2537, 937) == "DISCRETE");
    assert(encrypt_text("", 2537, 13) == "");
    assert(encrypt_text("123 !?", 2537, 13) == "");
    assert(decrypt_text("", 2537, 937) == "");
    assert(decrypt_text(encrypt_text("DISCRETE", 2537, 13), 2537, 937) == "DISCRETE");
    assert(decrypt_text(encrypt_text("abc", 2537, 13), 2537, 937) == "ABCX");   // padding kept
    threw = false;
    try { decrypt_text("2537 0001", 2537, 937); } // C >= n
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
    try { decrypt_text("12a4", 2537, 937); } // bad character
    catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
    

    cout << "\nAll tests passed.";

    return 0;
}
