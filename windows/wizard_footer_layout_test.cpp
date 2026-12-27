#include "wizard_footer_layout.h"
#include <cstdlib>
#include <iostream>
#include <limits>
void require(bool value){if(!value)std::exit(1);}
int main(){
    using namespace wizard_footer_layout;
    require(stack_review_row(0));
    require(stack_review_row(280));
    require(stack_review_row(359.9));
    require(!stack_review_row(360));
    require(!stack_review_row(620));
    require(stack_review_row(std::numeric_limits<double>::quiet_NaN()));
    require(stack_review_row(std::numeric_limits<double>::infinity()));
    require(choose(660,240,260)==arrangement{});
    require(choose(508,240,260)==arrangement{});
    require(choose(507,240,260)==arrangement{true,false,false});
    require(choose(280,240,260)==arrangement{true,false,false});
    require(choose(220,240,160)==arrangement{true,true,false});
    require(choose(220,160,240)==arrangement{true,false,true});
    require(choose(120,240,260)==arrangement{true,true,true});
    require(choose(0,240,260)==arrangement{true,true,true});
    require(choose(std::numeric_limits<double>::quiet_NaN(),240,260)==arrangement{true,true,true});
    std::cout<<"WIZARD_FOOTER_WIDTH_PURE_PASS\n";
}
