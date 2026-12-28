#include <openssl/bytestring.h>
#include <openssl/mldsa.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <time.h>
#include <vector>

namespace {

constexpr size_t key_count = 42;
constexpr size_t batch_count = 32;
constexpr uint8_t context[] = "Antelope-MLDSA87-Digest-v1";

using digest_type = std::array<uint8_t, SHA256_DIGEST_LENGTH>;
using signature_type = std::array<uint8_t, MLDSA87_SIGNATURE_BYTES>;

struct key_fixture {
   std::array<uint8_t, MLDSA87_PUBLIC_KEY_BYTES> encoded;
   MLDSA87_public_key parsed;
};

struct batch_fixture {
   digest_type digest;
   std::array<signature_type, key_count> signatures;
};

struct scenario {
   const char* name;
   size_t signatures_per_qc;
   size_t qc_count;
};

constexpr std::array<scenario, 5> scenarios{{
   {"single_signature", 1, 1},
   {"qc_15", 15, 1},
   {"qc_21", 21, 1},
   {"dual_qc_15", 15, 2},
   {"dual_qc_21", 21, 2}
}};

constexpr std::array<const char*, 2> mode_names{{"cached_parsed_key", "parse_each_verify"}};

struct sample {
   size_t trial;
   size_t job;
   uint64_t wall_ns;
   uint64_t cpu_ns;
};

void require(bool condition, const char* message) {
   if (!condition)
      throw std::runtime_error(message);
}

digest_type digest_of(const std::string& message) {
   digest_type digest;
   require(SHA256(reinterpret_cast<const uint8_t*>(message.data()), message.size(), digest.data()),
           "SHA256 failed");
   return digest;
}

uint64_t read_clock(clockid_t clock) {
   timespec value;
   require(clock_gettime(clock, &value) == 0, "clock_gettime failed");
   return uint64_t(value.tv_sec) * 1000000000 + value.tv_nsec;
}

void make_fixtures(std::vector<key_fixture>& keys, std::vector<batch_fixture>& batches) {
   for (size_t i = 0; i < batches.size(); ++i)
      batches[i].digest = digest_of("Antelope PQ QC benchmark digest " + std::to_string(i));

   for (size_t i = 0; i < keys.size(); ++i) {
      // Public, deterministic test seeds. They must never protect real accounts.
      const auto seed = digest_of("Antelope PQ QC benchmark public test seed " + std::to_string(i));
      MLDSA87_private_key private_key;
      require(MLDSA87_private_key_from_seed(&private_key, seed.data(), seed.size()), "Key generation failed");
      require(MLDSA87_public_from_private(&keys[i].parsed, &private_key), "Public key derivation failed");

      bssl::ScopedCBB encoded;
      require(CBB_init(encoded.get(), MLDSA87_PUBLIC_KEY_BYTES), "CBB initialization failed");
      require(MLDSA87_marshal_public_key(encoded.get(), &keys[i].parsed), "Public key encoding failed");
      require(CBB_len(encoded.get()) == keys[i].encoded.size(), "Unexpected public key size");
      std::memcpy(keys[i].encoded.data(), CBB_data(encoded.get()), keys[i].encoded.size());

      for (auto& batch : batches) {
         require(MLDSA87_sign(batch.signatures[i].data(), &private_key,
                             batch.digest.data(), batch.digest.size(), context, sizeof(context) - 1),
                 "Signing failed");
      }
   }
}

size_t verify_qc(const std::vector<key_fixture>& keys, const batch_fixture& batch,
                 size_t first, size_t count, bool parse_each) {
   size_t verified = 0;
   for (size_t i = first; i < first + count; ++i) {
      MLDSA87_public_key parsed;
      const auto* public_key = &keys[i].parsed;
      if (parse_each) {
         CBS encoded;
         CBS_init(&encoded, keys[i].encoded.data(), keys[i].encoded.size());
         require(MLDSA87_parse_public_key(&parsed, &encoded) && CBS_len(&encoded) == 0,
                 "Public key parsing failed");
         public_key = &parsed;
      }
      const auto& signature = batch.signatures[i];
      require(MLDSA87_verify(public_key, signature.data(), signature.size(),
                             batch.digest.data(), batch.digest.size(), context, sizeof(context) - 1),
              "Valid signature rejected");
      ++verified;
   }
   return verified;
}

size_t verify_scenario(const std::vector<key_fixture>& keys, const batch_fixture& batch,
                       const scenario& test, bool parse_each) {
   size_t verified = 0;
   // Active and pending use disjoint key ranges and the same block digest.
   // Both QCs are fully verified, without cross-policy result reuse.
   for (size_t qc = 0; qc < test.qc_count; ++qc)
      verified += verify_qc(keys, batch, qc * test.signatures_per_qc, test.signatures_per_qc, parse_each);
   return verified;
}

void validate_fixtures(const std::vector<key_fixture>& keys, const std::vector<batch_fixture>& batches) {
   for (size_t i = 0; i < keys.size(); ++i)
      for (size_t j = 0; j < i; ++j)
         require(keys[i].encoded != keys[j].encoded, "Duplicate fixture key");

   for (const auto& batch : batches) {
      verify_qc(keys, batch, 0, keys.size(), false);
      verify_qc(keys, batch, 0, keys.size(), true);
   }

   const auto& batch = batches.front();
   const auto& signature = batch.signatures.front();
   auto invalid_signature = signature;
   invalid_signature[0] ^= 1;
   require(!MLDSA87_verify(&keys[0].parsed, invalid_signature.data(), invalid_signature.size(),
                            batch.digest.data(), batch.digest.size(), context, sizeof(context) - 1),
           "Corrupt signature accepted");
   auto wrong_digest = batch.digest;
   wrong_digest[0] ^= 1;
   require(!MLDSA87_verify(&keys[0].parsed, signature.data(), signature.size(),
                            wrong_digest.data(), wrong_digest.size(), context, sizeof(context) - 1),
           "Wrong digest accepted");
   require(!MLDSA87_verify(&keys[0].parsed, signature.data(), signature.size(),
                            batch.digest.data(), batch.digest.size(), nullptr, 0),
           "Wrong context accepted");
   require(!MLDSA87_verify(&keys[1].parsed, signature.data(), signature.size(),
                            batch.digest.data(), batch.digest.size(), context, sizeof(context) - 1),
           "Wrong key accepted");
}

void write_u32(std::ostream& out, uint32_t value) {
   for (unsigned i = 0; i < 4; ++i)
      out.put(static_cast<char>(value >> (8 * i)));
}

void save_fixtures(const std::filesystem::path& path, const std::vector<key_fixture>& keys,
                   const std::vector<batch_fixture>& batches) {
   std::ofstream out(path, std::ios::binary);
   out.exceptions(std::ios::failbit | std::ios::badbit);
   out.write("PQQCBEN1", 8);
   write_u32(out, keys.size());
   write_u32(out, batches.size());
   for (const auto& key : keys)
      out.write(reinterpret_cast<const char*>(key.encoded.data()), key.encoded.size());
   for (const auto& batch : batches) {
      out.write(reinterpret_cast<const char*>(batch.digest.data()), batch.digest.size());
      for (const auto& signature : batch.signatures)
         out.write(reinterpret_cast<const char*>(signature.data()), signature.size());
   }
}

size_t argument(const char* text) {
   size_t consumed = 0;
   const auto value = std::stoul(text, &consumed);
   require(consumed == std::strlen(text) && value > 0 && value <= 100000, "Invalid numeric argument");
   return value;
}

} // namespace

int main(int argc, char** argv) try {
   require(argc == 5, "Usage: qc_verify_benchmark OUTPUT_DIR SAMPLES_PER_TRIAL TRIALS WARMUP_SAMPLES");
   const std::filesystem::path output = argv[1];
   const size_t samples_per_trial = argument(argv[2]);
   const size_t trials = argument(argv[3]);
   const size_t warmup = argument(argv[4]);
   require(samples_per_trial <= 100000 / trials, "Too many samples");
   require(std::filesystem::is_directory(output), "Output directory does not exist");

   std::vector<key_fixture> keys(key_count);
   std::vector<batch_fixture> batches(batch_count);
   make_fixtures(keys, batches);
   validate_fixtures(keys, batches);
   save_fixtures(output / "fixtures.bin", keys, batches);
   std::cout << "Fixture checks passed: 42 distinct keys, 32 digest batches, both verification modes, 4 rejection checks."
             << std::endl;

   constexpr size_t jobs = scenarios.size() * mode_names.size();
   for (size_t i = 0; i < warmup; ++i) {
      for (size_t job = 0; job < jobs; ++job)
         verify_scenario(keys, batches[i % batches.size()], scenarios[job % scenarios.size()],
                          job / scenarios.size() != 0);
   }

   std::vector<sample> results;
   results.reserve(trials * samples_per_trial * jobs);
   std::array<size_t, jobs> order;
   std::iota(order.begin(), order.end(), 0);
   std::mt19937 random(0x50415143);
   uint64_t timed_validations = 0;
   for (size_t trial = 0; trial < trials; ++trial) {
      for (size_t i = 0; i < samples_per_trial; ++i) {
         std::shuffle(order.begin(), order.end(), random);
         const auto& batch = batches[(i + trial * 17) % batches.size()];
         for (const auto job : order) {
            const auto& test = scenarios[job % scenarios.size()];
            const bool parse_each = job / scenarios.size() != 0;
            const auto cpu_start = read_clock(CLOCK_THREAD_CPUTIME_ID);
            const auto wall_start = read_clock(CLOCK_MONOTONIC_RAW);
            const auto verified = verify_scenario(keys, batch, test, parse_each);
            const auto wall_end = read_clock(CLOCK_MONOTONIC_RAW);
            const auto cpu_end = read_clock(CLOCK_THREAD_CPUTIME_ID);
            timed_validations += verified;
            results.push_back({trial + 1, job, wall_end - wall_start, cpu_end - cpu_start});
         }
         if ((i + 1) % 250 == 0 || i + 1 == samples_per_trial)
            std::cout << "Trial " << trial + 1 << '/' << trials << ": " << i + 1 << '/'
                      << samples_per_trial << " samples per scenario and mode" << std::endl;
      }
   }

   size_t signatures_per_iteration = 0;
   for (const auto& test : scenarios)
      signatures_per_iteration += test.signatures_per_qc * test.qc_count;
   require(timed_validations == trials * samples_per_trial * mode_names.size() * signatures_per_iteration,
           "Verification count mismatch");

   std::ofstream csv(output / "samples.csv");
   csv.exceptions(std::ios::failbit | std::ios::badbit);
   csv << "trial,mode,scenario,signatures,wall_ns,cpu_ns\n";
   for (const auto& result : results) {
      const auto& test = scenarios[result.job % scenarios.size()];
      csv << result.trial << ',' << mode_names[result.job / scenarios.size()] << ',' << test.name << ','
          << test.signatures_per_qc * test.qc_count << ',' << result.wall_ns << ',' << result.cpu_ns << '\n';
   }

   std::ofstream metadata(output / "metadata.json");
   metadata.exceptions(std::ios::failbit | std::ios::badbit);
   metadata << "{\n"
            << "  \"samples_per_trial\": " << samples_per_trial << ",\n"
            << "  \"trials\": " << trials << ",\n"
            << "  \"warmup_samples_per_case\": " << warmup << ",\n"
            << "  \"distinct_keys\": " << keys.size() << ",\n"
            << "  \"digest_batches\": " << batches.size() << ",\n"
            << "  \"message_bytes\": " << sizeof(digest_type) << ",\n"
            << "  \"public_key_bytes\": " << MLDSA87_PUBLIC_KEY_BYTES << ",\n"
            << "  \"signature_bytes\": " << MLDSA87_SIGNATURE_BYTES << ",\n"
            << "  \"parsed_public_key_bytes\": " << sizeof(MLDSA87_public_key) << ",\n"
            << "  \"context\": \"Antelope-MLDSA87-Digest-v1\",\n"
            << "  \"negative_checks_passed\": 4,\n"
            << "  \"fixture_verifications_passed\": " << keys.size() * batches.size() * mode_names.size() << ",\n"
            << "  \"timed_verifications_passed\": " << timed_validations << ",\n"
            << "  \"sample_count\": " << results.size() << ",\n"
            << "  \"worker_threads\": 1,\n"
            << "  \"cross_policy_result_reuse\": false,\n"
            << "  \"wall_clock\": \"CLOCK_MONOTONIC_RAW\",\n"
            << "  \"cpu_clock\": \"CLOCK_THREAD_CPUTIME_ID\"\n"
            << "}\n";
   std::cout << "Completed " << results.size() << " timed samples and " << timed_validations
             << " successful timed verifications." << std::endl;
   return 0;
} catch (const std::exception& error) {
   std::cerr << error.what() << '\n';
   return 1;
}
