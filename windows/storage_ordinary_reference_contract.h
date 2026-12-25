#pragma once
// An already imported ordinary field may have an opaque environment reference;
// the CLI applies references after literal options. Preserve both maps exactly.
// FTPS CA keeps its existing explicit replacement design instead.
namespace storage_reference_contract {
constexpr bool preserve(bool same_backend,bool special_ftps_ca,bool has_reference) noexcept {
    return same_backend && !special_ftps_ca && has_reference;
}
}