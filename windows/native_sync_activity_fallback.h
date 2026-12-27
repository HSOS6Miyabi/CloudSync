#pragma once
#include <cstdint>

// Truthful, unmeasured sync activity. No transfer row, byte estimate, %,
// provider/Shell publication, or completion authority. The desktop alone
// owns this latch; existing native SYNC START is its only opening event.
namespace native_sync_activity_fallback {
class Pass {
    std::uintptr_t child_=0;
public:
    constexpr void begin(std::uintptr_t child,bool native,bool admitted,bool running) noexcept {
        child_=native&&admitted&&running?child:0;
    }
    constexpr bool armed() const noexcept {return child_!=0;}
    constexpr bool clear() noexcept {
        const bool was=child_!=0;child_=0;return was;
    }
    constexpr bool visible(std::uintptr_t current,bool native,bool admitted,bool measured) const noexcept {
        return child_!=0&&child_==current&&native&&admitted&&!measured;
    }
};
constexpr bool lifecycle_contract() {
    Pass p;
    if(p.armed()||p.visible(1,true,true,false))return false;
    p.begin(0,true,true,true);if(p.armed())return false;
    p.begin(1,false,true,true);if(p.armed()||p.visible(1,true,true,false))return false;
    p.begin(1,true,false,true);if(p.armed()||p.visible(1,true,true,false))return false;
    p.begin(1,true,true,true);
    if(!p.armed()||!p.visible(1,true,true,false)||p.visible(2,true,true,false)||p.visible(1,false,true,false)
       ||p.visible(1,true,false,false)||p.visible(1,true,true,true))return false;
    // Measured progress suppresses the visual fallback, not its live latch.
    if(!p.armed())return false;
    if(!p.clear()||p.armed()||p.visible(1,true,true,false)||p.clear())return false;
    // Buffered SYNC START from an exited but not yet fully drained child.
    p.begin(1,true,true,false);if(p.armed()||p.visible(1,true,true,false))return false;
    p.begin(2,true,true,true);if(!p.armed()||!p.visible(2,true,true,false)||p.visible(1,true,true,false))return false;
    p.clear();p.begin(2,true,true,true);p.clear();return !p.armed()&&!p.visible(2,true,true,false);
}
static_assert(lifecycle_contract());
}
