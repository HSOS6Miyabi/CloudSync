#pragma once
#include <string>
#include <string_view>
#include <utility>
namespace managed_repository_parent {
// Presentation only: folder picker returns an existing parent, not a new
// repository. The unedited suggested prefix cannot be submitted. No filesystem,
// canonicalization, creation, authorization or path validity claim here.
// Manually entered paths keep their previous validation and backend checks.
struct Draft{
    std::wstring parent,prefix;
    std::wstring choose(std::wstring selected){
        if(selected.empty())return {};
        parent=std::move(selected);prefix=parent;
        if(prefix.back()!=L'\\'&&prefix.back()!=L'/')prefix.push_back(L'\\');
        return prefix;
    }
    bool waiting(std::wstring_view value) const{
        return !parent.empty()&&(value==parent||value==prefix);
    }
    void clear(){parent.clear();prefix.clear();}
};
}