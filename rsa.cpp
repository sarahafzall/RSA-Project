#include <string>
#include <iostream>
#include <stdexcept>
#include "rsa.h"
#include <string>
#include <vector>
using namespace std;

typedef unsigned long long uint64; // 64 bits: 0 to about 1.8 x 10^19

//helper for B0
uint64 add_UINT64(uint64 a, uint64 b, uint64 m) {
    if (a >= m - b) {
        return a - (m - b);
    }
    return a + b;
}
uint64 mul_mod(uint64 a, uint64 b, uint64 m) // B0
{
    if (m == 0) {
        throw std::invalid_argument("Undefined (m=0)");
    }
    a = a % m;
    b = b % m;
    uint64 result = 0;
    while (b > 0)
    {
        if (b % 2 != 0) result = add_UINT64(result, a, m);
        /*if (b % 2 != 0) result = (result + a) % m;    //edge case: may cause overflow issues
        a = (a + a) % m;*/
        a = add_UINT64(a, a, m);
        b = b / 2;
    }
    return result;
}
uint64 mod_exp(uint64 b, uint64 n, uint64 m) // B1
{
    if (m == 0) {
        throw std::invalid_argument("Undefined (m=0)");
    }
    uint64 x = 1 % m;
    uint64 power = b % m;
    while (n > 0)
    {
        if (n % 2 != 0) x = mul_mod(x, power, m);
        power = mul_mod(power, power, m);
        n = n / 2;
    }
    return x;
}
uint64 gcd(uint64 a, uint64 b) // B2
{
    if (b == 0) return a;
    return  gcd(b, a % b);
}
long long extended_gcd(long long a, long long b, long long& s, long long& t) // B3
{
    vector <long long> quotients;
    long long r0 = a;
    long long r1 = b;
    while (r1 != 0)
    {
        quotients.push_back(r0 / r1);
        long long temp = r0;
        r0 = r1;
        r1 = temp % r1;
        // r0 is now the gcd 
    }
    long long x, y;
    x = 1; y = 0;
    for (int i = (int)quotients.size() - 1; i >= 0; i--) {
        long long j = x; // temporary variable 
        x = y;
        y = j - (quotients[i] * y);

    }
    s = x; t = y;
    return r0;
}

uint64 mod_inverse(uint64 a, uint64 m) { // B4
    if (m == 0) {
        throw std::invalid_argument("Undefined (m=0)");
    }
    if (m > LLONG_MAX || a>LLONG_MAX) {
        throw std::invalid_argument("Parameters outside acceptable range");
    }
    long long s, t;
    if (extended_gcd(a, m, s, t) != 1) {
        throw std::invalid_argument("no inverse");
    }
    //Otherwise s·a ≡ 1 (mod m)
    long long r = s % (long long)m;
    if (r < 0) {
        r += m;
    }
    return r;
}
bool is_prime(uint64 n) { // B5
    if (n < 2) {
        return false;
    }
    for (uint64 d = 2; d <= n / d; d++) {
        if (n % d == 0) {
            return false;
        }
    }
    return true;

}


void generate_keys(uint64 p, uint64 q, uint64 e, uint64& n, uint64& d) // B6
{
    if (p >= UINT64_MAX || q >= UINT64_MAX || e >= UINT64_MAX || n >= UINT64_MAX || d >= UINT64_MAX) {
        throw std::invalid_argument("Parameters outside the acceptable range.");
    }
    if (p == q) {
        throw std::invalid_argument("p and q must be distinct");
    }
    if (p * q > UINT64_MAX) {
        throw std::invalid_argument("Parameters cannot be processed. Overflow risk");
    }
    if ((p - 1) * (q-1) > UINT64_MAX) {
        throw std::invalid_argument("Parameters cannot be processed. Overflow risk");
    }
    uint64 euler_tolent = (p - 1) * (q - 1);

    if (!is_prime(p) || !is_prime(q) || p == q || e <= 1 || e >= euler_tolent || gcd(e, euler_tolent) != 1)  throw std::invalid_argument("Invalid parameters.");
    n = p * q;
    d = mod_inverse(e, euler_tolent);
}


uint64 encrypt(uint64 M, uint64 n, uint64 e) { // B7
    if (M >= n || n==0 ||M<0) {
        throw invalid_argument("Invalid parameters");
    }
    return mod_exp(M, e, n);
}
uint64 decrypt(uint64 C, uint64 n, uint64 d) { // B7
    if (C >= n || n==0|| C<0) {
        throw invalid_argument("Invalid parameters");
    }
    return mod_exp(C, d, n);
}


int block_size(uint64 n) {
    if (n <= 25) {
        throw invalid_argument("ERROR: n must be greater than 25");
    }
    uint64 z = 25;     //z = z·100 + 25
    int k = 0;
    while (k<9&& z < n) {   //maximum block size can be 9
        if (z > (UINT64_MAX - 25) / 100){
            break;
        }
        z = (z * 100) + 25;
        if (z < n) {
            k++;
        }
    }
    return k;
}
string encrypt_text(const std::string& text, uint64 n, uint64 e) { // B8
    int k = block_size(n);
    string newText = "";
    for (int i = 0;i < (int)text.length();i++) {
        unsigned char ch = static_cast<unsigned char>(text[i]);         //in case character values<0
        if (isalpha(ch)) {
            newText += static_cast<char>(toupper(ch));
        }
    }
    while (newText.length() % k != 0) {     //while it is not a multiple of k
        newText.append("X");
    }

    //split into k-groups
    uint64 M = 0;
    string ciphertext = "";
    uint64 ans;
    string ansSTR;
    for (int start = 0;start < (int)newText.length() ; start += k) {
        M = 0;
        for (int j = start;j < start + k;j++) {
            M = (M * 100) + (newText[j] - 'A');
        }
        ans = encrypt(M, n, e);
        ansSTR = to_string(ans);
        if (ansSTR.length() < to_string(n).length()) {   //do we need to add any zeroes?
            ansSTR.insert(0, to_string(n).length() - ansSTR.length(), '0');
        }

        if (ciphertext.length() > 0) {
            ciphertext += " ";
        }
        ciphertext += ansSTR;
    }
    return ciphertext;
}
string decrypt_text(const std::string& blocks, uint64 n, uint64 d) { // B8
    uint64 num = 0;
    int k = block_size(n);
    if (blocks.empty()) {
        return "";
    }
    string newtext = "";
    uint64 M;
    for (int i = 0; i < (int)blocks.length(); i++) {
        if (blocks[i] == ' ') { // number complete
            M = decrypt(num, n, d);
            string block_chars(k, 'A');
            for (int j = k - 1; j >= 0; j--) {
                uint64 val = M % 100;
                if (val > 25) {
                    throw invalid_argument("the key is wrong");
                }
                block_chars[j] = static_cast<char>('A' + val);
                M = M / 100;
            }
            if (M != 0) {
                throw invalid_argument("the key is wrong");
            }
            newtext += block_chars;
            num = 0;
        }
        else {
            num = (num * 10) + (blocks[i] - '0');
        }
    }
    // processing last block
    if (!blocks.empty() && blocks.back() != ' ') {
        M = decrypt(num, n, d);
        string block_chars(k, 'A');
        for (int j = k - 1; j >= 0; j--) {
            uint64 val = M % 100;
            if (val > 25) {
                throw invalid_argument("the key is wrong");
            }
            block_chars[j] = static_cast<char>('A' + val);
            M = M / 100;
        }
        newtext += block_chars;
    }
    return newtext;
}
