#pragma once
#include <string_view>
namespace native_cf_first_use_notice {
enum class Stage { None, WitnessContext, OwnedRootQuery, ArmWitness, Volume, ExposePlaceholders, Connect };
constexpr Stage parse(std::string_view line) noexcept {
    if(line=="Error: CF provider stage: machine witness context")return Stage::WitnessContext;
    if(line=="Error: CF provider stage: initial owned-root query")return Stage::OwnedRootQuery;
    if(line=="Error: CF provider stage: arm machine witness")return Stage::ArmWitness;
    if(line=="Error: CF provider stage: native volume")return Stage::Volume;
    if(line=="Error: CF provider stage: native expose placeholders")return Stage::ExposePlaceholders;
    if(line=="Error: CF provider stage: native connect")return Stage::Connect;
    return Stage::None;
}
constexpr wchar_t const* code(Stage stage) noexcept {
    switch(stage){
        case Stage::WitnessContext:return L"CF-WITNESS-CONTEXT";
        case Stage::OwnedRootQuery:return L"CF-OWNED-ROOT-QUERY";
        case Stage::ArmWitness:return L"CF-ARM-WITNESS";
        case Stage::Volume:return L"CF-NATIVE-VOLUME";
        case Stage::ExposePlaceholders:return L"CF-EXPOSE-PLACEHOLDERS";
        case Stage::Connect:return L"CF-NATIVE-CONNECT";
        default:return L"";
    }
}
static_assert(parse("Error: CF provider stage: machine witness context")==Stage::WitnessContext);
static_assert(parse("Error: CF provider stage: initial owned-root query")==Stage::OwnedRootQuery);
static_assert(parse("Error: CF provider stage: arm machine witness")==Stage::ArmWitness);
static_assert(parse("Error: CF provider stage: native volume")==Stage::Volume);
static_assert(parse("Error: CF provider stage: native expose placeholders")==Stage::ExposePlaceholders);
static_assert(parse("Error: CF provider stage: native connect")==Stage::Connect);
static_assert(parse("Error: CF provider stage: native connect extra")==Stage::None);
static_assert(parse("prefix Error: CF provider stage: native connect")==Stage::None);
static_assert(parse("Caused by: CF provider stage: native connect")==Stage::None);
static_assert(parse("Error: CF provider stage: unknown")==Stage::None);
static_assert(std::wstring_view(code(Stage::None)).empty());
static_assert(std::wstring_view(code(Stage::ArmWitness))==L"CF-ARM-WITNESS");
}