#include "agent_line_framer.h"
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>

static void require(bool ok) { if (!ok) std::abort(); }

int main() {
    AgentLineFramer framer;
    std::vector<std::string> actual;
    int dropped = 0;
    auto line = [&](std::string const& value){ actual.push_back(value); };
    auto drop = [&]{ ++dropped; };
    require(framer.feed("normal\r", line, drop));
    require(framer.feed("\nnext\n", line, drop));
    require((actual == std::vector<std::string>{"normal", "next"}));
    actual.clear();
    std::string max(1024 * 1024, 'x');
    require(framer.feed(max, line, drop));
    require(framer.feed("\n", line, drop));
    require(actual.size() == 1 && actual.front() == max && dropped == 0);
    actual.clear();
    require(framer.feed(max.substr(1) + "\r\n", line, drop));
    require(actual.size() == 1 && actual.front().size() == max.size()-1 && dropped == 0);
    actual.clear();
    require(framer.feed(max + "\r\n", line, drop));
    require(actual.empty() && dropped == 1);
    require(framer.feed(max, line, drop));
    require(framer.feed("extra", line, drop));
    require(framer.feed("fragment\nreal\n", line, drop));
    require((actual == std::vector<std::string>{"real"}) && dropped == 2);
    actual.clear();
    require(framer.feed(max + "extra\nnext\n", line, drop));
    require((actual == std::vector<std::string>{"next"}) && dropped == 3);
    actual.clear();
    require(framer.feed(max + "extra", line, drop));
    framer.reset();
    require(framer.feed("new\n", line, drop));
    require((actual == std::vector<std::string>{"new"}) && dropped == 4);
    actual.clear();
    auto throwing_line = [&](std::string const& value) {
        if (value == "bad") throw std::runtime_error("fixture");
        line(value);
    };
    require(!framer.feed("bad\ngood\n", throwing_line, drop));
    require((actual == std::vector<std::string>{"good"}));
    actual.clear();
    auto throwing_drop = [&]{ ++dropped; throw std::runtime_error("fixture"); };
    require(!framer.feed(max + "excess\nvalid\n", line, throwing_drop));
    require((actual == std::vector<std::string>{"valid"}) && dropped == 5);
    actual.clear();
    require(!framer.feed(max + "excess", line, throwing_drop));
    require(framer.feed("tail\nnext\n", line, drop));
    require((actual == std::vector<std::string>{"next"}) && dropped == 6);

    auto ev = framer.evidence();
    require(!ev.incomplete_row && !ev.discarding_record);
    require(ev.dropped_record_seen && ev.callback_failed_seen);
    framer.reset(); // explicit new child: all previous-generation evidence gone
    ev = framer.evidence();
    require(!ev.incomplete_row && !ev.discarding_record &&
            !ev.dropped_record_seen && !ev.callback_failed_seen);
    require(framer.feed("partial", line, drop));
    ev = framer.evidence();
    require(ev.incomplete_row && !ev.discarding_record &&
            !ev.dropped_record_seen && !ev.callback_failed_seen);
    require(framer.feed("\n", line, drop));
    ev = framer.evidence();
    require(!ev.incomplete_row && !ev.discarding_record &&
            !ev.dropped_record_seen && !ev.callback_failed_seen);
    require(framer.feed(max+"overflow", line, drop));
    ev = framer.evidence();
    require(!ev.incomplete_row && ev.discarding_record &&
            ev.dropped_record_seen && !ev.callback_failed_seen);
    require(framer.feed("\n", line, drop));
    ev = framer.evidence();
    require(!ev.incomplete_row && !ev.discarding_record &&
            ev.dropped_record_seen && !ev.callback_failed_seen);
    require(!framer.feed("bad\n", throwing_line, drop));
    ev = framer.evidence();
    require(!ev.incomplete_row && !ev.discarding_record &&
            ev.dropped_record_seen && ev.callback_failed_seen);
    require(framer.feed("later\n", line, drop));
    ev = framer.evidence();
    require(ev.dropped_record_seen && ev.callback_failed_seen); // clean later row cannot erase evidence
}
