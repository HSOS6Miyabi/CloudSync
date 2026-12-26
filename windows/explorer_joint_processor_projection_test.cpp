// Pure resource projection regression, no Shell/WinRT/API/registry invocation.
// Compile standalone C++20; compile-time assertions cannot be disabled by NDEBUG.
#include "explorer_item_status_contract.h"
#include "../native/shell_processor_glyph_map.inc"
using namespace cloudsync::explorer_item_status;
constexpr verified_scope own{provider_kind::cloud_files,root_binding::owned_and_registered,item_binding::verified_owned_item};
constexpr bool full_projection(){
 for(unsigned mask=0;mask<16;++mask){
  for(unsigned i=0;i<4;++i){
   if(processor_glyph_map::resource(true,mask,i)!=((mask&(1u<<i))?241u+i:0u))return false;
   if(processor_glyph_map::resource(false,mask,i)!=0)return false;
   if(processor_glyph_map::specs[i].property!=3+static_cast<int>(i))return false;
  }
 }
 return true;
}
static_assert(full_projection());
static_assert(resolve(own,{evidence::present,evidence::present,evidence::present},language::english).icon_resource_id==232);
static_assert(resolve(own,{evidence::absent,evidence::present,evidence::present},language::simplified_chinese).icon_resource_id==233);
static_assert(resolve(own,{evidence::absent,evidence::absent,evidence::present},language::english).icon_resource_id==231);
static_assert(resolve(own,{evidence::unknown,evidence::present,evidence::present},language::english).operation==action::no_change);
static_assert(resolve(own,{evidence::absent,evidence::unknown,evidence::present},language::english).operation==action::no_change);
static_assert(resolve({}, {evidence::present,evidence::present,evidence::present},language::english).operation==action::no_change);
static_assert(resolve(own,{evidence::absent,evidence::absent,evidence::absent},language::english).operation==action::clear_own_badge);
// The joint queue never authorizes this pure resolver's negative/clear action.
int main(){return 0;}
