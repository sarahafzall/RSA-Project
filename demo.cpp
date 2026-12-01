#include <iostream>
#include <string>
#include "rsa.h"
using namespace std;

void demoEncrypt(string cleaned, int k) {
    while (cleaned.size() % k != 0) {
		cleaned += 'X';
	}
    for (size_t s = 0; s < cleaned.size(); s += k) {
        if (s){
			cout << " ";
		}
        for (int j = 0; j < k; j++) {
            int v = cleaned[s + j] - 'A';
            cout << v / 10 << v % 10;
        }
	}
}


int main() {
	uint64 p, q, e, n, d;
	while (true) {
		cout << "\nEnter p: ";
		cin >> p;
		cout << "\nEnter q: ";
		cin >> q;
		cout << "\nEnter e: ";
		cin >> e;
		try {
			generate_keys(p, q, e, n, d);
			break;
		}
		catch (const std::invalid_argument& ex) {
			cout << ex.what() << endl;
		}
	}

	cout << "\nPublic Key: n=> " << n << ", e=> " << e;
	cout << "\nPrivate Key: d=> " << d;
	cout << "\nBlock Size: k=> " << block_size(n);


	cout << "\nMessage: ";
	string message;
	cin.ignore();
	getline(cin, message);
	string cleaned = "";
	cout << "\nCleaned: ";
	for (int i = 0;i < message.length();i++) {
		if (isalpha(message[i])) {
			cleaned += toupper(message[i]);
		}
	}
	cout << cleaned;
	cout << "\nPlaintext: ";
	demoEncrypt(cleaned,block_size(n));
	string cipher = encrypt_text(message, n, e);
	cout << "\nCipher Text: " << cipher;
	cout << "\nDecrypted: " << decrypt_text(cipher, n, d);

	return 0;
}
