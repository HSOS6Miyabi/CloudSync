#pragma once
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

// Newline-delimited agent activity; the 1 MiB cap counts raw bytes before
// newline (including CR). An oversized record is discarded through its
// delimiter, never reinterpreted as another record across pipe reads.
class AgentLineFramer {
    static constexpr std::size_t max_line = 1024 * 1024;
    std::string pending_;
    bool discarding_ = false;
    bool dropped_record_seen_ = false;
    bool callback_failed_seen_ = false;
    void reset_frame() noexcept { pending_.clear(); discarding_ = false; }
public:
    struct Evidence {
        bool incomplete_row;
        bool discarding_record;
        bool dropped_record_seen;
        bool callback_failed_seen;
    };
    Evidence evidence() const noexcept {
        return {!pending_.empty(), discarding_, dropped_record_seen_, callback_failed_seen_};
    }
    // Public reset starts a new child/stream generation; delimiter handling
    // resets frame state only, retaining all uncertainty evidence for the child.
    void reset() noexcept {
        reset_frame();
        dropped_record_seen_ = false;
        callback_failed_seen_ = false;
    }

    // A callback failure is diagnostic, not a successful terminal event.
    // Consume the entire received chunk and report whether callbacks succeeded.
    template<class Line, class Dropped>
    bool feed(std::string_view bytes, Line line, Dropped dropped) {
        bool callbacks_ok = true;
        while (!bytes.empty()) {
            const auto nl = bytes.find('\n');
            const bool complete = nl != std::string_view::npos;
            const auto segment = bytes.substr(0, complete ? nl : bytes.size());
            bool oversized = false;
            if (!discarding_) {
                if (segment.size() > max_line - pending_.size()) {
                    pending_.clear();
                    discarding_ = true;
                    oversized = true;
                    dropped_record_seen_ = true;
                } else {
                    pending_.append(segment);
                }
            }
            std::string finished;
            const bool deliver = complete && !discarding_;
            if (deliver) {
                finished = std::move(pending_);
                if (!finished.empty() && finished.back() == '\r') finished.pop_back();
            }
            // Complete framing state before callbacks, including an oversized
            // line whose newline arrived in the same read as the excess bytes.
            if (complete) {
                reset_frame();
                bytes.remove_prefix(nl + 1);
            }
            if (oversized) {
                try { dropped(); } catch (...) { callbacks_ok = false; callback_failed_seen_ = true; }
            }
            if (deliver) {
                try { line(finished); } catch (...) { callbacks_ok = false; callback_failed_seen_ = true; }
            }
            if (!complete) break;
        }
        return callbacks_ok;
    }
};
