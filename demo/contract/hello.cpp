#include <eosio/eosio.hpp>
#include <string>

using namespace eosio;

class [[eosio::contract]] hello : public contract {
   public:
      using contract::contract;

      struct [[eosio::table]] greeting {
         name        user;
         std::string message;
         uint64_t    count;

         uint64_t primary_key()const { return user.value; }
      };

      using greetings_table = multi_index<"greetings"_n, greeting>;

      [[eosio::action]]
      void hi( name user, std::string message ) {
         require_auth( user );

         greetings_table greetings( get_self(), get_self().value );
         auto itr = greetings.find( user.value );
         if( itr == greetings.end() ) {
            greetings.emplace( user, [&]( auto& row ) {
               row.user = user;
               row.message = message;
               row.count = 1;
            });
         } else {
            greetings.modify( itr, same_payer, [&]( auto& row ) {
               row.message = message;
               ++row.count;
            });
         }

         print( "Hello, ", user, "! ", message );
      }
};
