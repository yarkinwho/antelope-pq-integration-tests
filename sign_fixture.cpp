#include <fc/crypto/hex.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/io/json.hpp>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

#include <iostream>
#include <string>
#include <vector>

// The runner supplies fresh local test material on stdin, never in process arguments.
int main(int argc, char** argv) try {
   FC_ASSERT(argc == 2 || argc == 3, "Expected a 32-byte signing digest in hex and optional test key index");
   const std::string key_index = argc == 3 ? argv[2] : "0";
   FC_ASSERT(key_index == "0" || key_index == "1", "Test key index must be 0 or 1");
   const std::string input = argv[1];
   FC_ASSERT(input.size() == 64 && input.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos,
             "Invalid signing digest");
   const fc::sha256 digest(input);
   constexpr uint8_t context[] = "Antelope-MLDSA87-Digest-v1";

   std::string producer_key, fixture_seed;
   FC_ASSERT(std::getline(std::cin, producer_key) && std::getline(std::cin, fixture_seed) && fixture_seed.size() == 64,
             "Expected local test credentials on stdin");
   const fc::crypto::private_key k1(producer_key);
   const auto seed = fc::sha256::hash("MLDSA87 fixture " + key_index + fixture_seed);
   MLDSA87_private_key private_key;
   MLDSA87_public_key public_key;
   FC_ASSERT(MLDSA87_private_key_from_seed(&private_key, reinterpret_cast<const uint8_t*>(seed.data()), seed.data_size()));
   FC_ASSERT(MLDSA87_public_from_private(&public_key, &private_key));
   bssl::ScopedCBB encoded;
   FC_ASSERT(CBB_init(encoded.get(), MLDSA87_PUBLIC_KEY_BYTES));
   FC_ASSERT(MLDSA87_marshal_public_key(encoded.get(), &public_key));
   std::vector<uint8_t> key_bytes(CBB_data(encoded.get()), CBB_data(encoded.get()) + CBB_len(encoded.get()));
   const fc::crypto::mldsa87::public_key key(key_bytes);

   auto sign = [&](const uint8_t* ctx, size_t length) {
      std::vector<uint8_t> bytes(MLDSA87_SIGNATURE_BYTES);
      FC_ASSERT(MLDSA87_sign(bytes.data(), &private_key,
                             reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(), ctx, length));
      return bytes;
   };
   auto wrap = [&](std::vector<uint8_t> bytes) {
      return fc::crypto::signature(fc::crypto::mldsa87::signature(key, std::move(bytes))).to_string();
   };
   auto valid = sign(context, sizeof(context) - 1);
   auto invalid = valid;
   invalid.back() ^= 1;
   const auto r1 = fc::crypto::private_key::regenerate<fc::crypto::r1::private_key_shim>(
      fc::sha256::hash("R1 fixture " + fixture_seed));

   fc::mutable_variant_object result;
   result("digest", digest.str())
         ("pq_public", fc::crypto::public_key(key).to_string({}))
         ("pq_public_raw", fc::to_hex(fc::raw::pack(fc::crypto::public_key(key))))
         ("pq_signature", wrap(valid))
         ("pq_invalid_signature", wrap(invalid))
         ("pq_wrong_context_signature", wrap(sign(nullptr, 0)))
         ("k1_public", k1.get_public_key().to_string({}))
         ("k1_public_raw", fc::to_hex(fc::raw::pack(k1.get_public_key())))
         ("k1_signature", k1.sign(digest).to_string())
         ("r1_public", r1.get_public_key().to_string({}))
         ("r1_public_raw", fc::to_hex(fc::raw::pack(r1.get_public_key())))
         ("r1_signature", r1.sign(digest).to_string());
   std::cout << fc::json::to_string(fc::variant(result), fc::json::yield_function_t()) << '\n';
   return 0;
} catch(...) {
   // A key parser exception can contain the private input.
   std::cerr << "Signing fixture failed\n";
   return 1;
}
