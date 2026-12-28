#include "../native/shell_thumbnail_dispatch.h"
#include <iostream>
#include <stdexcept>
#include <initializer_list>
using namespace cloudsync::shell_thumbnail_dispatch;
static void check(bool value){if(!value)throw std::runtime_error("local thumbnail result fence");}
int main(){
    ResidentWitness initial{1,2,3,4};
    for(ResidentWitness drift: {ResidentWitness{9,2,3,4},ResidentWitness{1,9,3,4},ResidentWitness{1,2,9,4},ResidentWitness{1,2,3,9}}){
        LocalAttemptFence f(true);
        ResidentWitness current=initial;
        int disposed=0,bitmap=7;
        auto observe=[&]{return current==initial;};
        check(f.allow(observe));
        current=drift;
        check(!accept_local_bitmap(true,bitmap,[&]{return f.still_resident(observe);},[&](int b){check(b==7);++disposed;}));
        check(bitmap==0&&disposed==1&&f.blocked());
        current=initial;
        check(!f.allow(observe));
    }
    {
        LocalAttemptFence f(true);
        bool resident=true;
        int bitmap=8,disposed=0;
        auto observe=[&]{return resident;};
        check(f.allow(observe));
        resident=false;
        check(!accept_local_bitmap(true,bitmap,[&]{return f.still_resident(observe);},[&](int){++disposed;}));
        check(bitmap==0&&disposed==1&&f.blocked());
    }
    {
        int bitmap=9,checks=0,disposed=0;
        check(accept_local_bitmap(true,bitmap,[&]{++checks;return true;},[&](int){++disposed;}));
        check(bitmap==9&&checks==1&&disposed==0);
        check(accept_local_bitmap(false,bitmap,[&]{++checks;return false;},[&](int){++disposed;}));
        check(bitmap==9&&checks==1&&disposed==0);
    }
    std::cout<<"THUMBNAIL_LOCAL_RESULT_FENCE_PASS identity_drifts=4 residency_drift=1 stable=1 legacy=1\n";
}
