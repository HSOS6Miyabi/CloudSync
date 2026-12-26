#include "../windows/notification_payload.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void require(bool condition, char const* message) {
    if (!condition) {
        std::cerr << "notification_payload: " << message << '\n';
        std::exit(1);
    }
}

bool contains(std::wstring const& value, std::wstring const& fragment) {
    return value.find(fragment) != std::wstring::npos;
}

std::size_t occurrences(std::wstring const& value, std::wstring const& fragment) {
    std::size_t count = 0;
    std::size_t position = 0;
    while ((position = value.find(fragment, position)) != std::wstring::npos) {
        ++count;
        position += fragment.size();
    }
    return count;
}

void check_payload(cs_notice::Kind kind, bool chinese, std::wstring const& key) {
    const std::wstring title = L"A & <title> \"quoted\" 'text'>";
    const std::wstring message = L"Message & <body> \"quoted\" 'text'>";
    const auto xml = cs_notice::payload(kind, chinese, title, message, key);
    const bool complete = kind == cs_notice::Kind::complete;
    const std::wstring activity = key + L".activity";
    const std::wstring folder = key + L".folder";

    require(!xml.empty(), "valid hex profile key returned an empty payload");
    require(occurrences(xml, L"<toast ") == 1 && occurrences(xml, L"</toast>") == 1,
            "payload must have one toast root");
    require(contains(xml, L"<binding template=\"ToastGeneric\">") &&
                occurrences(xml, L"<text>") == 2 && occurrences(xml, L"</text>") == 2,
            "payload must contain two ToastGeneric text fields");
    require(contains(xml, L"<toast launch=\"" + (complete ? folder : activity) + L"\">"),
            "toast launch target does not match the notification body target");

    const std::wstring escaped_title = L"A &amp; &lt;title&gt; &quot;quoted&quot; &apos;text&apos;&gt;";
    const std::wstring escaped_message = L"Message &amp; &lt;body&gt; &quot;quoted&quot; &apos;text&apos;&gt;";
    require(contains(xml, L"<text>" + escaped_title + L"</text>"), "title was not XML-escaped");
    require(contains(xml, L"<text>" + escaped_message + L"</text>"), "message was not XML-escaped");

    const std::wstring activity_label = chinese ? L"\u67e5\u770b\u6d3b\u52a8" : L"View activity";
    const std::wstring folder_label = chinese ? L"\u6253\u5f00\u6587\u4ef6\u5939" : L"Open folder";
    require(contains(xml, L"<action activationType=\"foreground\" content=\"" + activity_label +
                             L"\" arguments=\"" + activity + L"\"/>"),
            "activity button is missing, not foreground, or has the wrong argument");
    require(contains(xml, L"<action activationType=\"foreground\" content=\"" + folder_label +
                             L"\" arguments=\"" + folder + L"\"/>"),
            "folder button is missing, not foreground, or has the wrong argument");
    require(occurrences(xml, L"<action ") == 2, "payload must contain exactly two action buttons");

    if (complete) {
        require(contains(xml, L"<audio silent=\"true\"/>"), "complete payload must be silent");
        require(occurrences(xml, L"<audio") == 1, "complete payload must contain one audio element");
    } else {
        require(occurrences(xml, L"<audio") == 0, "non-complete payload must not add silent audio");
    }
}

} // namespace

int main() {
    using cs_notice::Kind;
    cs_notice::NotificationThrottle first, second;
    require(first.admit(Kind::complete,L"",L"",0), "first completion suppressed");
    require(first.admit(Kind::attention,L"a",L"x",1), "first warning suppressed");
    require(first.admit(Kind::conflict,L"b",L"x",2), "different warning suppressed");
    require(!first.admit(Kind::attention,L"a",L"x",30000), "alternating warning repeated");
    require(second.admit(Kind::attention,L"a",L"x",30000), "workspace shared throttle");
    require(first.admit(Kind::attention,L"a",L"x",30001), "duplicate extended quiet period");
    require(!first.admit(Kind::complete,L"",L"",59999), "completion repeated too soon");
    require(first.admit(Kind::complete,L"",L"",60000), "completion never rearmed");
    const std::wstring visible(384, L'z');
    require(first.admit(Kind::retained,L"a",visible,60001), "new warning suppressed");
    require(!first.admit(Kind::retained,L"a",visible+L"hidden",60002), "invisible suffix repeated warning");
    for (int i=0;i<64;++i)
        require(first.admit(Kind::attention,L"a",std::to_wstring(i),60003), "distinct warning suppressed");
    require(first.admit(Kind::retained,L"a",visible,60004), "oldest entry not evicted");

    const std::wstring key = L"0123456789ABCDEF";
    const std::vector<cs_notice::Kind> kinds = {
        cs_notice::Kind::complete,
        cs_notice::Kind::attention,
        cs_notice::Kind::conflict,
        cs_notice::Kind::retained,
    };
    for (const auto kind : kinds) {
        check_payload(kind, false, key);
        check_payload(kind, true, key);
    }

    require(cs_notice::payload(cs_notice::Kind::complete, false, L"title", L"message", L"").empty(),
            "empty profile key must be rejected");
    require(cs_notice::payload(cs_notice::Kind::complete, false, L"title", L"message", L"AB12-GH").empty(),
            "non-hex profile key must be rejected");
    return 0;
}
