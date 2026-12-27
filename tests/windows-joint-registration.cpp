#include "../native/joint_registration.h"
#include <cassert>

int main() {
    using namespace cs_registration;
    BY_HANDLE_FILE_INFORMATION f{};
    f.dwVolumeSerialNumber = 41;
    f.nFileIndexHigh = 42;
    f.nFileIndexLow = 43;
    Identity original{}, result{};
    original.volume = f.dwVolumeSerialNumber;
    original.high = f.nFileIndexHigh;
    original.low = f.nFileIndexLow;
    original.generation.Data1 = 7;
    auto accepts = [&](Identity candidate) {
        return decode(&candidate, sizeof candidate, f, result);
    };
    assert(accepts(original));
    assert(is_legacy(legacy, sizeof legacy));
    assert(!decode(legacy, sizeof legacy, f, result));
    assert(!decode(&original, sizeof original - 1, f, result));
    assert(!decode(&original, sizeof original + 1, f, result));
    auto changed = original;
    changed.provider.Data1 ^= 1;
    assert(!accepts(changed));
    changed.provider = GUID_NULL;
    assert(!accepts(changed));
    changed = original;
    changed.generation = GUID_NULL;
    assert(!accepts(changed));
    changed = original;
    changed.volume++;
    assert(!accepts(changed));
    changed = original;
    changed.low++;
    assert(!accepts(changed));
    changed = original;
    changed.high++;
    assert(!accepts(changed));
    changed = original;
    changed.magic[0] = 0;
    assert(!accepts(changed));
}
