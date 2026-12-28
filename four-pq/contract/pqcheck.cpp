#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>

using namespace eosio;

class [[eosio::contract]] pqcheck : public contract {
   public:
      using contract::contract;

      [[eosio::action]]
      void verify( const checksum256& digest, const signature& sig, const public_key& key ) {
         check( recover_key(digest, sig) == key, "unexpected recovered public key" );
         assert_recover_key( digest, sig, key );
      }

      [[eosio::action]]
      void assertkey( const checksum256& digest, const signature& sig, const public_key& key ) {
         assert_recover_key( digest, sig, key );
      }
};
