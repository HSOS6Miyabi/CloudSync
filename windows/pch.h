// Keep this prefix in sync with main.cpp through Microsoft.Windows.ApplicationModel.Resources.h.
#include <windows.h>
#ifdef CLOUDSYNC_WPS_PENDING_RECOVERY_ONLY
#error Historical owner-specific pending recovery was retired; no generic replacement authority.
#endif
#include <dwmapi.h>
#include <set>
#include <array>
#include <optional>
#include <atomic>
#include <utility>
#include <map>
#include <iterator>
#include <cwctype>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <appmodel.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <winsvc.h>
#include <microsoft.ui.xaml.window.h>
#include <cmath>
#include <ctime>
#include <cstdint>
#include <deque>
#include <sstream>
#include <iomanip>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Microsoft.UI.Xaml.Input.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <variant>
#include "transparent_name_crypt.h"
#include <winhttp.h>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <winrt/Microsoft.UI.Text.h>
#include <fstream>
#include <string>
#include "agent_line_framer.h"
#include "local_build_identity_label.h"
#include "wps_login_action_grid.h"
#include "machine_install_admission.h"
#ifndef CLOUDSYNC_LOCAL_BUILD_ID
#define CLOUDSYNC_LOCAL_BUILD_ID L""
#endif
#include <vector>
#include <chrono>
#include <algorithm>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Text.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Microsoft.UI.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
