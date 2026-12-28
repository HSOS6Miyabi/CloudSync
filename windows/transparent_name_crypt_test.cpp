#include "transparent_name_crypt.h"
#ifdef NDEBUG
#error transparent_name_crypt_test requires assertions
#endif
#include <cassert>
#include <iostream>

int main() {
    using namespace transparent_name_crypt;

    // 1. Empty key: returns std::nullopt (zero derivation; caller shows raw scrambled names verbatim)
    assert(!NameCipher::derive(L"", L"", Mode::Auto).has_value());

    // 2. Derive default-salt & custom-salt keys
    auto nosalt = NameCipher::derive(L"my-secret-key-2026", L"", Mode::Auto);
    auto salted = NameCipher::derive(L"my-secret-key-2026", L"my-optional-salt", Mode::Auto);
    auto wrong  = NameCipher::derive(L"wrong-key-2026", L"", Mode::Auto);
    assert(nosalt.has_value() && salted.has_value() && wrong.has_value());

    // 3. Official rclone v1.76.1 Standard Base32 vectors (default salt)
    struct Pair { wchar_t const* raw; wchar_t const* plain; };
    const Pair b32[] = {
        {L"8td6i5qkrgo4n0qfl2iv5gj4uc", L"Projects"},
        {L"b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg", L"科研财务2026"},
        {L"bi3rg1ttc5dd0782s00lre12oc7ofhechr6eb841nbidp6crdvcbqf24bk3cld7dnvnbh97uhrsnd33b9oamnm9o5ncmncgaicie2so", L"VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma"},
    };
    for (auto const& v : b32) {
        nosalt->set_mode(Mode::StandardBase32);
        assert(nosalt->try_decrypt_segment(v.raw) == std::optional<std::wstring>(v.plain));
        nosalt->set_mode(Mode::Auto);
        assert(nosalt->decrypt_segment_lossy(v.raw) == v.plain);
        assert(wrong->decrypt_segment_lossy(v.raw) == v.raw);
    }

    // 4. Official rclone v1.76.1 / OpenList Standard Base64 vectors (custom salt)
    const Pair b64[] = {
        {L"u9wnVQvW8GGe3njB2Usy0w", L"Projects"},
        {L"cqz0I-Ruq6HsutzYndslgSQZtx9_qbq4cSAljaJJil4", L"科研财务2026"},
        {L"5A-AoWRL_C4_3ydw9p1lmihgGhRcQH8VW2AsZO9eIzmjhZN3tXpYS5OBdHySAsiUzKraaHGeW3B3qJ1Jm6U0tQ", L"VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma"},
    };
    for (auto const& v : b64) {
        salted->set_mode(Mode::StandardBase64);
        assert(salted->try_decrypt_segment(v.raw) == std::optional<std::wstring>(v.plain));
        salted->set_mode(Mode::Auto);
        assert(salted->decrypt_segment_lossy(v.raw) == v.plain);
        assert(nosalt->decrypt_segment_lossy(v.raw) == v.raw);
    }

    // 5. Official rclone v1.76.1 / OpenList Standard Base32768 vectors (default salt)
    const Pair b32768[] = {
        {L"䧭䂅郻楤艺攂牅棄ꂟ", L"Projects"},
        {L"半狜楡㑨㾸ꁝ凰搪艊隚箸⤽鋺彥昻薫薛ʟ", L"科研财务2026"},
        {L"咣鑡鸌㯭ဈ⦠ᐻ庂蟧衑忱錮卤⎋瀙㿛幌喯☫盌簇嵟菑䬾淜萃⺩螶蔩蜗夷塪濲庼ʟ", L"VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma"},
    };
    for (auto const& v : b32768) {
        nosalt->set_mode(Mode::StandardBase32768);
        assert(nosalt->try_decrypt_segment(v.raw) == std::optional<std::wstring>(v.plain));
        nosalt->set_mode(Mode::Auto);
        assert(nosalt->decrypt_segment_lossy(v.raw) == v.plain);
        assert(wrong->decrypt_segment_lossy(v.raw) == v.raw);
    }

    // 6. Official rclone v1.76.1 / OpenList Obfuscate vectors (default salt)
    const Pair obf[] = {
        {L"74.kMJEzxON", L"Projects"},
        {L"114.礛硞赬勫8682", L"科研财务2026"},
        {L"7.ZivCPsrkIrgvCtxihHmvigxsvCReqi_9793_ EptleFixeKeqqe", L"VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma"},
    };
    for (auto const& v : obf) {
        nosalt->set_mode(Mode::Obfuscate);
        assert(nosalt->try_decrypt_segment(v.raw) == std::optional<std::wstring>(v.plain));
        nosalt->set_mode(Mode::Auto);
        assert(nosalt->decrypt_segment_lossy(v.raw) == v.plain);
        assert(wrong->decrypt_segment_lossy(v.raw) == v.raw);
    }

    // 7. Mixed plaintext + encrypted sibling/nested path preservation
    nosalt->set_mode(Mode::Auto);
    std::wstring mixed = L"PublicTeam/b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg/1. Introduction/74.kMJEzxON/2026.01";
    assert(nosalt->decrypt_path_lossy(mixed) == L"PublicTeam/科研财务2026/1. Introduction/Projects/2026.01");
    assert(wrong->decrypt_path_lossy(mixed) == mixed);

    std::cout << "TRANSPARENT_NAME_CRYPT_CPP_ORACLE_PASS\n";
    return 0;
}