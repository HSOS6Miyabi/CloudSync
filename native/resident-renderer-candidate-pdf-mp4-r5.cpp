// DETACHED FUTURE LIBRARY CANDIDATE -- not built, installed or called.
// Compile only for an independently supervised, approved isolated renderer.
// No registry lookup, Shell association discovery, path opening, or command line.
// The caller must supply an already verified read-only private-stage file handle,
// exact identity and current policy, and independently contain the worker and
// enforce deadline/cleanup/IPC framing. No current caller or approved CLSID exists.
//
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <ocidl.h>
#include <thumbcache.h>
#include <shobjidl.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <atomic>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <climits>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>
#include <mutex>
#include <cmath>
#include <bit>
#include <shcore.h>
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Graphics.Imaging.h>
#include <winrt/Windows.Data.Pdf.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <vector>
#include <array>
#include <string>

namespace cloudsync_resident_renderer_candidate {
using Microsoft::WRL::ComPtr;
constexpr std::uint64_t kMaxPng = 8ull * 1024 * 1024;
constexpr UINT kMinEdge = 16, kMaxEdge = 1024;
const HRESULT kUnsupported = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
const HRESULT kInvalidData = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

// Future build-owned allowlist ONLY: no identifier from a request, environment,
// registry discovery, or stage file. It must pin real handler/module provenance
// and forbid CloudSync's own thumbnail handler. No existing approved identities
// were proven, so this candidate fails closed for every extension.
static const CLSID* approved_provider(std::wstring_view) noexcept { return nullptr; }

struct FileIdentity {
    FILE_ID_INFO id{};
    std::uint64_t length{};
};
static HRESULT file_identity(HANDLE h, FileIdentity& out) noexcept {
    if (!h || h == INVALID_HANDLE_VALUE || GetFileType(h) != FILE_TYPE_DISK) return kInvalidData;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    FILE_STANDARD_INFO standard{};
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        !GetFileInformationByHandleEx(h, FileStandardInfo, &standard, sizeof(standard)) ||
        !GetFileInformationByHandleEx(h, FileIdInfo, &out.id, sizeof(out.id))) return kInvalidData;
    constexpr DWORD reject = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
        FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE;
    if (tag.FileAttributes & reject || standard.Directory || standard.DeletePending ||
        standard.EndOfFile.QuadPart < 0) return kInvalidData;
    out.length = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
    return S_OK;
}
static bool same(const FileIdentity& a, const FileIdentity& b) noexcept {
    return a.length == b.length && a.id.VolumeSerialNumber == b.id.VolumeSerialNumber &&
        std::memcmp(a.id.FileId.Identifier, b.id.FileId.Identifier, 16) == 0;
}
struct HandleCloser {
    void operator()(void* h) const noexcept { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
using UniqueHandle = std::unique_ptr<void, HandleCloser>;
// The supervisor already acquired and inherited an exact read-only stage lease.
// Duplicate the existing authorized handle only, with identical access, no
// inheritance, no path lookup and no new access request in the AppContainer.
static UniqueHandle duplicate_authorized_read_stage(HANDLE source) noexcept {
    HANDLE copy=nullptr;
    if(!source || source==INVALID_HANDLE_VALUE ||
       !DuplicateHandle(GetCurrentProcess(),source,GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS)) return {};
    return UniqueHandle(copy);
}
struct BitmapCloser { void operator()(HBITMAP h) const noexcept { if (h) DeleteObject(h); } };
using UniqueBitmap = std::unique_ptr<std::remove_pointer_t<HBITMAP>, BitmapCloser>;

// Fixed source/destination length; seek arithmetic is checked before conversion.
static bool bounded_seek(std::uint64_t current, std::uint64_t end, std::uint64_t bound,
                         LARGE_INTEGER delta, DWORD origin, std::uint64_t& out) noexcept {
    const auto base = origin == STREAM_SEEK_SET ? 0 :
        origin == STREAM_SEEK_CUR ? current : origin == STREAM_SEEK_END ? end : UINT64_MAX;
    if (base > bound) return false;
    if (delta.QuadPart < 0) {
        const auto n = static_cast<std::uint64_t>(-(delta.QuadPart + 1)) + 1;
        if (n > base) return false;
        out = base - n;
    } else {
        const auto n = static_cast<std::uint64_t>(delta.QuadPart);
        if (n > bound - base) return false;
        out = base + n;
    }
    return true;
}

// All logical IStream clones share the one authorized read-only file object.
// DuplicateHandle shares the native file cursor, so each Read synchronizes
// checked seek+read under the shared backing mutex and uses its own position.
// No pathname or new file access request is made by the stream or its clones.
class ReadOnlyStage final : public IStream {
    struct Backing {
        UniqueHandle h;
        FileIdentity identity;
        std::mutex lock;
        Backing(UniqueHandle&& file,const FileIdentity& id) noexcept:h(std::move(file)),identity(id){}
    };
public:
    ReadOnlyStage(UniqueHandle&& h, const FileIdentity& identity):
        backing_(std::make_shared<Backing>(std::move(h),identity)),len_(identity.length) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** p) override {
        if (!p) return E_POINTER;
        *p = nullptr;
        if (iid != IID_IUnknown && iid != IID_ISequentialStream && iid != IID_IStream) return E_NOINTERFACE;
        *p = static_cast<IStream*>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { const ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE Read(void* p, ULONG count, ULONG* got) override {
        std::lock_guard<std::mutex> guard(backing_->lock);
        if (got) *got = 0;
        if (count && !p) return STG_E_INVALIDPOINTER;
        const auto n = static_cast<DWORD>(std::min<std::uint64_t>(count, len_ - pos_));
        if (!n) return count == 0 ? S_OK : S_FALSE;
        LARGE_INTEGER target{};target.QuadPart=static_cast<LONGLONG>(pos_);
        if(!SetFilePointerEx(backing_->h.get(),target,nullptr,FILE_BEGIN)) return STG_E_SEEKERROR;
        DWORD read = 0;
        if (!ReadFile(backing_->h.get(), p, n, &read, nullptr)) return STG_E_READFAULT;
        if (read > n) return STG_E_READFAULT;
        pos_ += read; if (got) *got = read;
        return read == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG* written) override {
        if (written) *written = 0; return STG_E_ACCESSDENIED;
    }
    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER d, DWORD origin, ULARGE_INTEGER* result) override {
        std::lock_guard<std::mutex> guard(backing_->lock);
        std::uint64_t at = 0;
        if (!bounded_seek(pos_, len_, len_, d, origin, at)) return STG_E_INVALIDFUNCTION;
        // Seek changes only this logical stream position. Read repositions
        // the shared native cursor atomically with the actual bounded read.
        pos_ = at; if (result) result->QuadPart = at; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER) override { return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override { return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG* s, DWORD) override {
        std::lock_guard<std::mutex> guard(backing_->lock);
        if (!s) return E_POINTER; *s = {}; s->type = STGTY_STREAM; s->cbSize.QuadPart = len_; s->grfMode = STGM_READ; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IStream** p) override {
        if (!p) return E_POINTER; *p = nullptr;
        std::lock_guard<std::mutex> guard(backing_->lock);
        FileIdentity before{};
        if(FAILED(file_identity(backing_->h.get(),before)) || !same(before,backing_->identity))return STG_E_READFAULT;
        ComPtr<IStream> stream;
        stream.Attach(new (std::nothrow) ReadOnlyStage(backing_,pos_));
        if(!stream)return E_OUTOFMEMORY;
        *p=stream.Detach();return S_OK;
    }
private:
    ReadOnlyStage(std::shared_ptr<Backing> backing,std::uint64_t position) noexcept:
        backing_(std::move(backing)),len_(backing_->identity.length),pos_(position){}
    std::atomic<ULONG> refs_{1};
    std::shared_ptr<Backing> backing_;
    std::uint64_t len_{}, pos_{};
};

// WIC destination has a hard write/seek limit, not merely a post-encode limit.
// Failure discards the private output; no partially encoded bytes are published.
class BoundedPngStream final : public IStream {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** p) override {
        if (!p) return E_POINTER; *p = nullptr;
        if (iid != IID_IUnknown && iid != IID_ISequentialStream && iid != IID_IStream) return E_NOINTERFACE;
        *p = static_cast<IStream*>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { const ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE Read(void* p, ULONG count, ULONG* got) override {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        if (got) *got = 0; if (count && !p) return STG_E_INVALIDPOINTER;
        const auto available = pos_ < bytes.size() ? bytes.size() - pos_ : 0;
        const auto n = std::min<std::uint64_t>(count, available);
        if (n) std::memcpy(p, bytes.data() + static_cast<size_t>(pos_), static_cast<size_t>(n));
        pos_ += n; if (got) *got = static_cast<ULONG>(n); return n == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Write(const void* p, ULONG count, ULONG* written) override {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        if (written) *written = 0; if (count && !p) return STG_E_INVALIDPOINTER;
        if (!count) return S_OK;
        if (count > kMaxPng - pos_) { limit_failed = true; return STG_E_MEDIUMFULL; }
        const auto end = static_cast<size_t>(pos_ + count);
        try { if (end > bytes.size()) bytes.resize(end); } catch (...) { limit_failed = true; return E_OUTOFMEMORY; }
        std::memcpy(bytes.data() + static_cast<size_t>(pos_), p, count);
        pos_ = end; if (written) *written = count; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER d, DWORD origin, ULARGE_INTEGER* result) override {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        std::uint64_t at = 0;
        if (!bounded_seek(pos_, bytes.size(), kMaxPng, d, origin, at)) { limit_failed = true; return STG_E_INVALIDFUNCTION; }
        pos_ = at; if (result) result->QuadPart = at; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER size) override {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        if (size.QuadPart > kMaxPng) { limit_failed = true; return STG_E_MEDIUMFULL; }
        try { bytes.resize(static_cast<size_t>(size.QuadPart)); } catch (...) { limit_failed = true; return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override {
        std::lock_guard<std::mutex> guard(lock_);
        return sealed_ ? STG_E_REVERTED : S_OK;
    }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG* s, DWORD) override {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        if (!s) return E_POINTER; *s = {}; s->type = STGTY_STREAM; s->cbSize.QuadPart = bytes.size(); s->grfMode = STGM_READWRITE; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IStream** p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT take_completed(std::vector<std::uint8_t>& output) {
        std::lock_guard<std::mutex> guard(lock_);
        if (sealed_) return STG_E_REVERTED;
        sealed_ = true;
        if (limit_failed || bytes.empty() || bytes.size() > kMaxPng) return kInvalidData;
        output = std::move(bytes);
        return S_OK;
    }
    std::vector<std::uint8_t> bytes;
    bool limit_failed = false;
private:
    std::atomic<ULONG> refs_{1};
    std::mutex lock_;
    bool sealed_=false;
    std::uint64_t pos_{};
};

static HRESULT encode_png(HBITMAP bitmap, WTS_ALPHATYPE alpha, UINT edge,
                          std::vector<std::uint8_t>& encoded) {
    BITMAP bm{};
    if (!bitmap || GetObjectW(bitmap, sizeof(bm), &bm) != sizeof(bm) ||
        bm.bmWidth <= 0 || bm.bmHeight <= 0 ||
        static_cast<UINT>(bm.bmWidth) > edge || static_cast<UINT>(bm.bmHeight) > edge) return kInvalidData;
    ComPtr<IWICImagingFactory> factory;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmap> input;
    hr = factory->CreateBitmapFromHBITMAP(bitmap, nullptr, alpha == WTSAT_ARGB ? WICBitmapUseAlpha : WICBitmapIgnoreAlpha, &input);
    if (FAILED(hr)) return hr;
    ComPtr<BoundedPngStream> stream;
    stream.Attach(new (std::nothrow) BoundedPngStream());
    if (!stream) return E_OUTOFMEMORY;
    ComPtr<IWICBitmapEncoder> encoder;
    hr = factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder);
    if (FAILED(hr)) return hr;
    hr = encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> properties;
    hr = encoder->CreateNewFrame(&frame, &properties);
    if (FAILED(hr)) return hr;
    hr = frame->Initialize(properties.Get()); if (FAILED(hr)) return hr;
    hr = frame->SetSize(static_cast<UINT>(bm.bmWidth), static_cast<UINT>(bm.bmHeight)); if (FAILED(hr)) return hr;
    WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
    hr = frame->SetPixelFormat(&format); if (FAILED(hr)) return hr;
    ComPtr<IWICFormatConverter> converter;
    hr = factory->CreateFormatConverter(&converter); if (FAILED(hr)) return hr;
    hr = converter->Initialize(input.Get(), format, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) return hr;
    hr = frame->WriteSource(converter.Get(), nullptr); if (FAILED(hr)) return hr;
    hr = frame->Commit(); if (FAILED(hr)) return hr;
    hr = encoder->Commit(); if (FAILED(hr)) return hr;
    return stream.Get()->take_completed(encoded);
}

// Call only on one dedicated supervised STA worker thread, after actual isolated
// helper, source handle and fixed provider provenance are independently approved.
// Caller must close/flush writable stage handles before creating a compatible
// immutable read lease; with a conflicting existing handle ReOpenFile fails closed.
// The parent independently supplies timeout, Job/containment, response cap and
// exact post-render source hash/authority recheck; this is not that supervisor.
HRESULT render_bound_stage(HANDLE private_verified_read_handle,
                           const FileIdentity& expected,
                           std::wstring_view trusted_extension,
                           std::uint64_t max_source_bytes, UINT edge,
                           std::vector<std::uint8_t>& png) noexcept {
    png.clear();
    const CLSID* fixed = approved_provider(trusted_extension);
    if (!fixed) return kUnsupported;
    if (edge < kMinEdge || edge > kMaxEdge || !max_source_bytes ||
        !expected.length || expected.length > max_source_bytes) return E_INVALIDARG;
    try {
        FileIdentity before{};
        if (FAILED(file_identity(private_verified_read_handle, before)) || !same(before, expected)) return kInvalidData;
        UniqueHandle lease(ReOpenFile(private_verified_read_handle, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT));
        if (!lease || lease.get() == INVALID_HANDLE_VALUE) return kInvalidData;
        FileIdentity reopened{};
        if (FAILED(file_identity(lease.get(), reopened)) || !same(reopened, expected)) return kInvalidData;
        ComPtr<IStream> source;
        source.Attach(new (std::nothrow) ReadOnlyStage(std::move(lease), reopened));
        if (!source) return E_OUTOFMEMORY;
        ComPtr<IThumbnailProvider> provider;
        HRESULT hr = CoCreateInstance(*fixed, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&provider));
        if (FAILED(hr)) return hr;
        ComPtr<IInitializeWithStream> init;
        hr = provider.As(&init);
        if (FAILED(hr)) return kUnsupported;
        hr = init->Initialize(source.Get(), STGM_READ);
        if (FAILED(hr)) return hr;
        HBITMAP returned = nullptr;
        WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
        hr = provider->GetThumbnail(edge, &returned, &alpha);
        UniqueBitmap bitmap(returned);
        if (FAILED(hr) || !bitmap) return FAILED(hr) ? hr : kInvalidData;
        std::vector<std::uint8_t> staged;
        hr = encode_png(bitmap.get(), alpha, edge, staged);
        if (FAILED(hr)) return hr;
        FileIdentity after{};
        if (FAILED(file_identity(private_verified_read_handle, after)) || !same(after, expected)) return kInvalidData;
        png = std::move(staged);
        return S_OK;
    } catch (...) {
        png.clear();
        return E_UNEXPECTED;
    }
}
// PDF: built-in Windows.Data.Pdf, not the shell association or a third-party
// provider CLSID. The parent must select this fixed route only for the
// authenticated source extension .pdf, and supervise a dedicated MTA worker.
// Never call from the UI/STA, or directly for a placeholder/original pathname.
static bool png_header_and_end(const std::vector<std::uint8_t>& b, UINT edge) noexcept {
    constexpr std::uint8_t sig[] = {137,80,78,71,13,10,26,10};
    constexpr std::uint8_t ihdr[] = {0,0,0,13,'I','H','D','R'};
    constexpr std::uint8_t iend[] = {0,0,0,0,'I','E','N','D',174,66,96,130};
    if (b.size() < 33 + sizeof(iend) || std::memcmp(b.data(), sig, sizeof(sig)) ||
        std::memcmp(b.data()+8, ihdr, sizeof(ihdr)) ||
        std::memcmp(b.data()+b.size()-sizeof(iend), iend, sizeof(iend))) return false;
    auto be = [&](size_t n) {
        return (std::uint32_t(b[n])<<24)|(std::uint32_t(b[n+1])<<16)|
               (std::uint32_t(b[n+2])<<8)|std::uint32_t(b[n+3]);
    };
    const auto width=be(16), height=be(20);
    return width && height && width<=edge && height<=edge;
}

// PNG destination width/height are requested in DIPs; the actual encoded pixel
// raster can be larger. Only a structurally admissible oversize result permits
// one strictly smaller request. Do not decode or publish that first result.
static bool pdf_smaller_dip_request(const std::vector<std::uint8_t>& encoded, UINT edge,
                                    UINT old_w, UINT old_h, UINT& new_w, UINT& new_h) noexcept {
    if (edge < kMinEdge || edge > kMaxEdge || !old_w || !old_h ||
        old_w > edge || old_h > edge || encoded.size() > kMaxPng ||
        !png_header_and_end(encoded, UINT_MAX) || png_header_and_end(encoded, edge)) return false;
    const auto be = [&](size_t n) {
        return (std::uint32_t(encoded[n])<<24)|(std::uint32_t(encoded[n+1])<<16)|
               (std::uint32_t(encoded[n+2])<<8)|std::uint32_t(encoded[n+3]);
    };
    const std::uint64_t physical_long=std::max(be(16),be(20));
    // One pixel of conservative rounding headroom; the output must still pass
    // the original inclusive edge validator, not this estimate.
    const std::uint64_t target=edge-1u;
    const auto shrink=[&](UINT v) {
        return static_cast<UINT>(std::max<std::uint64_t>(1, std::uint64_t(v)*target/physical_long));
    };
    UINT w=shrink(old_w),h=shrink(old_h);
    // Only the direction-consistent shorter axis can round upward by at most
    // one DIP. Both explicitly requested dimensions otherwise round down
    // independently, which can over-shrink the shorter side. Keep the already
    // conservative long-axis floor and all original request/edge ceilings.
    const auto short_ceil=[&](UINT v,UINT new_long) {
        const std::uint64_t product=std::uint64_t(v)*target;
        const std::uint64_t rounded=(product+physical_long-1)/physical_long;
        return static_cast<UINT>(std::clamp<std::uint64_t>(rounded,1,std::min(v,new_long)));
    };
    const UINT first_w=be(16),first_h=be(20);
    if (old_w>old_h && first_w>first_h) h=short_ceil(old_h,w);
    else if (old_h>old_w && first_h>first_w) w=short_ceil(old_w,h);
    // Square or direction disagreement retains the original two-axis floor.
    if (w>old_w || h>old_h || std::max(w,h)>=std::max(old_w,old_h)) return false;
    new_w=w;new_h=h;return true;
}

static HRESULT render_pdf_stream(IStream* source, UINT edge, std::vector<std::uint8_t>& result) {
    using namespace winrt::Windows::Storage::Streams;
    using namespace winrt::Windows::Data::Pdf;
    using winrt::Windows::Graphics::Imaging::BitmapEncoder;
    if (!source) return E_POINTER;
    IRandomAccessStream input{nullptr};
    winrt::check_hresult(CreateRandomAccessStreamOverStream(
        source, BSOS_DEFAULT, winrt::guid_of<IRandomAccessStream>(), winrt::put_abi(input)));
    if (!input || !input.CanRead() || input.CanWrite()) return kInvalidData;
    input.Seek(0);
    auto doc=PdfDocument::LoadFromStreamAsync(input).get();
    if (!doc || doc.PageCount()==0) return kInvalidData;
    auto page=doc.GetPage(0);
    if (!page) return kInvalidData;
    const auto size=page.Size();
    const double w=size.Width, h=size.Height;
    if (!std::isfinite(w) || !std::isfinite(h) || w<=0 || h<=0) return kInvalidData;
    const double factor=std::min(1.0, double(edge)/std::max(w,h));
    const auto px=[&](double v){return static_cast<UINT>(std::clamp(std::floor(v*factor), 1.0, double(edge)));};
    const UINT requested_w=px(w),requested_h=px(h);
    // Both attempts use the same authenticated page, fixed PNG encoder and
    // original supervisor deadline, never another worker or source open.
    auto render_once=[&](UINT dw,UINT dh,std::vector<std::uint8_t>& encoded)->HRESULT {
        PdfPageRenderOptions render;
        render.DestinationWidth(dw);
        render.DestinationHeight(dh);
        render.BitmapEncoderId(BitmapEncoder::PngEncoderId());
        ComPtr<BoundedPngStream> sink;
        sink.Attach(new (std::nothrow) BoundedPngStream());
        if (!sink) return E_OUTOFMEMORY;
        IRandomAccessStream output{nullptr};
        winrt::check_hresult(CreateRandomAccessStreamOverStream(
            sink.Get(), BSOS_DEFAULT, winrt::guid_of<IRandomAccessStream>(), winrt::put_abi(output)));
        if (!output || !output.CanWrite()) return kInvalidData;
        page.RenderToStreamAsync(output, render).get();
        if (!output.FlushAsync().get()) return STG_E_WRITEFAULT;
        output.Close();
        output=nullptr;
        return sink.Get()->take_completed(encoded);
    };
    std::vector<std::uint8_t> encoded;
    auto hr=render_once(requested_w,requested_h,encoded);
    if (FAILED(hr)) return hr;
    if (!png_header_and_end(encoded, edge)) {
        UINT reduced_w=0,reduced_h=0;
        if (!pdf_smaller_dip_request(encoded,edge,requested_w,requested_h,reduced_w,reduced_h)) return kInvalidData;
        // Destroy the first bounded result before allocating another bounded sink.
        // At most two renders (each <=kMaxPng); no oversized result is returned.
        std::vector<std::uint8_t>().swap(encoded);
        hr=render_once(reduced_w,reduced_h,encoded);
        if (FAILED(hr)) return hr;
    }
    page.Close();
    page=nullptr;
    doc=nullptr;
    input.Close();
    input=nullptr;
    if (!png_header_and_end(encoded, edge)) return kInvalidData;
    // Full encoded image validation and source digest/current authority
    // recheck still belong to Rust render_verified before any publication.
    result=std::move(encoded);
    return S_OK;
}

HRESULT render_bound_pdf_stage(HANDLE private_verified_read_handle,
                               const FileIdentity& expected,
                               std::wstring_view trusted_extension,
                               std::uint64_t max_source_bytes, UINT edge,
                               std::vector<std::uint8_t>& png) noexcept {
    png.clear();
    if (trusted_extension != L"pdf" && trusted_extension != L"PDF") return kUnsupported;
    if (edge<kMinEdge || edge>kMaxEdge || !max_source_bytes ||
        !expected.length || expected.length>max_source_bytes) return E_INVALIDARG;
    APTTYPE apartment{}; APTTYPEQUALIFIER qualifier{};
    if (FAILED(CoGetApartmentType(&apartment,&qualifier)) || apartment!=APTTYPE_MTA) return kUnsupported;
    try {
        FileIdentity before{};
        if (FAILED(file_identity(private_verified_read_handle,before)) || !same(before,expected)) return kInvalidData;
        UniqueHandle lease(duplicate_authorized_read_stage(private_verified_read_handle));
        if (!lease || lease.get()==INVALID_HANDLE_VALUE) return kInvalidData;
        FileIdentity reopened{};
        if (FAILED(file_identity(lease.get(),reopened)) || !same(reopened,expected)) return kInvalidData;
        ComPtr<IStream> source;
        source.Attach(new (std::nothrow) ReadOnlyStage(std::move(lease),reopened));
        if (!source) return E_OUTOFMEMORY;
        std::vector<std::uint8_t> staged;
        const auto hr=render_pdf_stream(source.Get(),edge,staged);
        if (FAILED(hr)) return hr;
        FileIdentity after{};
        if (FAILED(file_identity(private_verified_read_handle,after)) || !same(after,expected)) return kInvalidData;
        png=std::move(staged);
        return S_OK;
    } catch (const winrt::hresult_error& e) {
        png.clear();
        return e.code();
    } catch (const std::bad_alloc&) {
        png.clear();
        return E_OUTOFMEMORY;
    } catch (...) {
        png.clear();
        return E_UNEXPECTED;
    }
}
// Video: fixed Microsoft Media Foundation byte-stream Source Reader route,
// never a URL, file path, Shell extension or installed thumbnail provider.
// Only the authenticated mp4 extension, and native stream dimensions whose
// explicit decoded byte budget permits this first-frame thumbnail job.
struct MfLifetime {
    bool started=false;
    ~MfLifetime(){if(started) MFShutdown();}
};
static bool frame_bounds(UINT32 w, UINT32 h, std::uint64_t budget) noexcept {
    if (!w || !h || !budget || w>UINT_MAX/4u) return false;
    const auto row=std::uint64_t(w)*4;
    return row<=budget && std::uint64_t(h)<=budget/row &&
        std::uint64_t(h)<=UINT_MAX/row;
}
static HRESULT video_frame_layout(IMFMediaType* type, std::uint64_t budget,
                                  UINT32& width, UINT32& height, bool require_rgb) {
    if(!type)return E_POINTER;
    GUID major{},subtype{};
    if(FAILED(type->GetGUID(MF_MT_MAJOR_TYPE,&major))||major!=MFMediaType_Video||
       FAILED(MFGetAttributeSize(type,MF_MT_FRAME_SIZE,&width,&height))||
       !frame_bounds(width,height,budget))return kInvalidData;
    if(require_rgb &&
       (FAILED(type->GetGUID(MF_MT_SUBTYPE,&subtype))||subtype!=MFVideoFormat_RGB32))return kInvalidData;
    return S_OK;
}
// Legacy 2D/linear buffer fallback only for an explicitly negotiated RGB32
// contiguous format. MF_MT_DEFAULT_STRIDE describes contiguous representation,
// not the physical pitch of an arbitrary native 2D surface.
static HRESULT contiguous_rgb32_layout(IMFMediaType* type,UINT32 w,UINT32 h,
    std::uint64_t budget,LONG& stride,DWORD& expected) noexcept {
    UINT32 actual_w=0,actual_h=0,raw_stride=0;
    if(FAILED(video_frame_layout(type,budget,actual_w,actual_h,true))||actual_w!=w||actual_h!=h||
       FAILED(type->GetUINT32(MF_MT_DEFAULT_STRIDE,&raw_stride)))return kUnsupported;
    static_assert(sizeof(LONG)==sizeof(UINT32));
    stride=std::bit_cast<LONG>(raw_stride);
    const std::int64_t signed_stride=stride;
    const auto abs_stride=static_cast<std::uint64_t>(signed_stride<0?-signed_stride:signed_stride);
    const auto row=std::uint64_t(w)*4;
    // RGB32 contiguous rows are already DWORD-aligned. Reject padding or
    // unspecified/ambiguous orientation instead of guessing a layout.
    if(!frame_bounds(w,h,budget)||abs_stride!=row)return kUnsupported;
    expected=static_cast<DWORD>(row*h);
    return S_OK;
}
static HRESULT copy_contiguous_rgb32(const BYTE* base,DWORD available,LONG stride,UINT32 w,UINT32 h,
    std::uint64_t budget,std::vector<std::uint8_t>& frame) {
    if(!base||!frame_bounds(w,h,budget))return kInvalidData;
    const auto row=std::uint64_t(w)*4;const auto total=row*h;
    const std::int64_t step=stride;
    if(!step||static_cast<std::uint64_t>(step<0?-step:step)!=row||available!=total)return kInvalidData;
    std::vector<std::uint8_t> staged(static_cast<size_t>(total));
    for(UINT32 y=0;y<h;++y){
        const auto off=row*(step<0?(h-1-y):y);
        if(off>total-row)return kInvalidData;
        std::memcpy(staged.data()+size_t(y)*size_t(row),base+size_t(off),size_t(row));
    }
    frame=std::move(staged);return S_OK;
}
static HRESULT copy_legacy_rgb32(IMFMediaBuffer* buffer,IMFMediaType* type,UINT32 w,UINT32 h,
    std::uint64_t budget,std::vector<std::uint8_t>& frame) {
    LONG stride=0;DWORD expected=0;
    const auto layout=contiguous_rgb32_layout(type,w,h,budget,stride,expected);
    if(FAILED(layout))return layout;
    ComPtr<IMF2DBuffer> legacy;
    auto hr=buffer->QueryInterface(IID_PPV_ARGS(&legacy));
    if(SUCCEEDED(hr)){
        if(!legacy)return kInvalidData;
        DWORD count=0;hr=legacy->GetContiguousLength(&count);
        if(FAILED(hr))return hr;
        if(count!=expected)return kInvalidData;
        // The documented API copies into caller-owned contiguous storage,
        // avoiding unsafe guesses about native pitch/accessible memory.
        std::vector<BYTE> bytes(expected);
        hr=legacy->ContiguousCopyTo(bytes.data(),expected);
        if(FAILED(hr))return hr;
        return copy_contiguous_rgb32(bytes.data(),count,stride,w,h,budget,frame);
    }
    if(hr!=E_NOINTERFACE)return hr;
    // IMFMediaBuffer-only synchronous sample: no writable use of its pointer,
    // no asynchronous sharing of the sample, exact current/max byte bounds.
    BYTE* bytes=nullptr;DWORD max=0,current=0;
    hr=buffer->Lock(&bytes,&max,&current);if(FAILED(hr))return hr;
    struct Unlock {IMFMediaBuffer* b;bool pending=true;
        ~Unlock(){if(pending)b->Unlock();}
        HRESULT close(){pending=false;return b->Unlock();}}
        unlock{buffer};
    if(!bytes||current!=expected||max<current||std::uint64_t(max)>budget)return kInvalidData;
    std::vector<std::uint8_t> staged;
    hr=copy_contiguous_rgb32(bytes,current,stride,w,h,budget,staged);
    const auto unlocked=unlock.close();
    if(FAILED(hr))return hr;if(FAILED(unlocked))return unlocked;
    frame=std::move(staged);return S_OK;
}

static HRESULT copy_video_rgb32(IMFSample* sample,IMFMediaType* negotiated, UINT32 w, UINT32 h,
                                std::uint64_t budget, std::vector<std::uint8_t>& frame) {
    if(!sample||!frame_bounds(w,h,budget))return kInvalidData;
    DWORD count=0;
    if(FAILED(sample->GetBufferCount(&count))||count!=1)return kUnsupported;
    ComPtr<IMFMediaBuffer> buffer;
    HRESULT hr=sample->GetBufferByIndex(0,&buffer);
    if(FAILED(hr))return hr;
    ComPtr<IMF2DBuffer2> two;
    hr=buffer.As(&two);
    // Only explicit interface absence selects the separately bounded
    // contiguous representation, not arbitrary COM or geometry failure.
    if(hr==E_NOINTERFACE)return copy_legacy_rgb32(buffer.Get(),negotiated,w,h,budget,frame);
    if(FAILED(hr))return hr;
    BYTE* top=nullptr;
    BYTE* base=nullptr;
    LONG pitch=0;
    DWORD accessible=0;
    hr=two->Lock2DSize(MF2DBuffer_LockFlags_Read,&top,&pitch,&base,&accessible);
    if(FAILED(hr))return hr;
    struct Unlock { IMF2DBuffer2* b; ~Unlock(){b->Unlock2D();} } unlock{two.Get()};
    if(!top||!base||!accessible||std::uint64_t(accessible)>budget)return kInvalidData;
    const auto addr=reinterpret_cast<std::uintptr_t>(top);
    const auto begin=reinterpret_cast<std::uintptr_t>(base);
    if(addr<begin||addr-begin>=accessible)return kInvalidData;
    const std::uint64_t row=std::uint64_t(w)*4;
    const std::int64_t step=pitch;
    if(!step||std::uint64_t(step<0?-step:step)<row||row>accessible)return kInvalidData;
    frame.resize(static_cast<size_t>(row*h));
    const auto first=static_cast<std::int64_t>(addr-begin);
    for(UINT32 y=0;y<h;++y){
        const auto offset=first+step*static_cast<std::int64_t>(y);
        if(offset<0||std::uint64_t(offset)>std::uint64_t(accessible)-row)return kInvalidData;
        std::memcpy(frame.data()+size_t(y)*size_t(row),base+size_t(offset),size_t(row));
    }
    return S_OK;
}

static HRESULT encode_video_rgb32(const std::vector<std::uint8_t>& frame,
                                  UINT32 width,UINT32 height,UINT edge,
                                  std::vector<std::uint8_t>& png) {
    if(!frame_bounds(width,height,frame.size())||
       frame.size()!=std::uint64_t(width)*height*4)return kInvalidData;
    ComPtr<IWICImagingFactory> factory;
    HRESULT hr=CoCreateInstance(CLSID_WICImagingFactory,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&factory));
    if(FAILED(hr))return hr;
    ComPtr<IWICBitmap> input;
    // WIC copies the bounded top-down BGRX memory into the bitmap.
    hr=factory->CreateBitmapFromMemory(width,height,GUID_WICPixelFormat32bppBGR,width*4,
        static_cast<UINT>(frame.size()),const_cast<BYTE*>(frame.data()),&input);
    if(FAILED(hr))return hr;
    const double factor=std::min(1.0,double(edge)/std::max(width,height));
    const auto px=[&](UINT32 v){return static_cast<UINT>(std::clamp(std::floor(double(v)*factor),1.0,double(edge)));};
    const UINT out_w=px(width),out_h=px(height);
    ComPtr<IWICBitmapScaler> scaled;
    hr=factory->CreateBitmapScaler(&scaled);if(FAILED(hr))return hr;
    hr=scaled->Initialize(input.Get(),out_w,out_h,WICBitmapInterpolationModeFant);if(FAILED(hr))return hr;
    ComPtr<BoundedPngStream> sink;sink.Attach(new(std::nothrow) BoundedPngStream());
    if(!sink)return E_OUTOFMEMORY;
    ComPtr<IWICBitmapEncoder> encoder;
    hr=factory->CreateEncoder(GUID_ContainerFormatPng,nullptr,&encoder);if(FAILED(hr))return hr;
    hr=encoder->Initialize(sink.Get(),WICBitmapEncoderNoCache);if(FAILED(hr))return hr;
    ComPtr<IWICBitmapFrameEncode> output;ComPtr<IPropertyBag2> properties;
    hr=encoder->CreateNewFrame(&output,&properties);if(FAILED(hr))return hr;
    hr=output->Initialize(properties.Get());if(FAILED(hr))return hr;
    hr=output->SetSize(out_w,out_h);if(FAILED(hr))return hr;
    WICPixelFormatGUID format=GUID_WICPixelFormat24bppBGR;
    hr=output->SetPixelFormat(&format);if(FAILED(hr))return hr;
    ComPtr<IWICFormatConverter> converter;
    hr=factory->CreateFormatConverter(&converter);if(FAILED(hr))return hr;
    hr=converter->Initialize(scaled.Get(),format,WICBitmapDitherTypeNone,nullptr,0.0,WICBitmapPaletteTypeCustom);
    if(FAILED(hr))return hr;
    hr=output->WriteSource(converter.Get(),nullptr);if(FAILED(hr))return hr;
    hr=output->Commit();if(FAILED(hr))return hr;
    hr=encoder->Commit();if(FAILED(hr))return hr;
    std::vector<std::uint8_t> encoded;
    hr=sink.Get()->take_completed(encoded);if(FAILED(hr))return hr;
    if(!png_header_and_end(encoded,edge))return kInvalidData;
    png=std::move(encoded);return S_OK;
}

static HRESULT render_mp4_stream(IStream* source, std::uint64_t max_decoded_bytes,
                                UINT edge,std::vector<std::uint8_t>& png) {
    if(!source||!max_decoded_bytes)return E_INVALIDARG;
    LARGE_INTEGER zero{}; ULARGE_INTEGER at{};
    const auto rewind=source->Seek(zero,STREAM_SEEK_SET,&at);
    if(FAILED(rewind)||at.QuadPart!=0)return FAILED(rewind)?rewind:kInvalidData;
    MfLifetime lifetime;
    HRESULT hr=MFStartup(MF_VERSION,MFSTARTUP_FULL);
    if(FAILED(hr))return hr;
    lifetime.started=true;
    ComPtr<IMFByteStream> bytes;
    hr=MFCreateMFByteStreamOnStream(source,&bytes);if(FAILED(hr))return hr;
    // Byte-stream source resolver only; no URL, external file name or namespace.
    // Some resolvers require a MIME hint; do not synthesize a file URL.
    ComPtr<IMFAttributes> byte_attributes;
    if(SUCCEEDED(bytes.As(&byte_attributes))){
        hr=byte_attributes->SetString(MF_BYTESTREAM_CONTENT_TYPE,L"video/mp4");
        if(FAILED(hr))return hr;
    }
    ComPtr<IMFAttributes> attrs;
    hr=MFCreateAttributes(&attrs,3);if(FAILED(hr))return hr;
    hr=attrs->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING,TRUE);if(FAILED(hr))return hr;
    hr=attrs->SetUINT32(MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS,FALSE);if(FAILED(hr))return hr;
    hr=attrs->SetUINT32(MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING,FALSE);if(FAILED(hr))return hr;
    ComPtr<IMFSourceReader> reader;
    hr=MFCreateSourceReaderFromByteStream(bytes.Get(),attrs.Get(),&reader);if(FAILED(hr))return hr;
    const DWORD video=MF_SOURCE_READER_FIRST_VIDEO_STREAM;
    hr=reader->SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS,FALSE);if(FAILED(hr))return hr;
    hr=reader->SetStreamSelection(video,TRUE);if(FAILED(hr))return hr;
    // Check native dimensions before asking for decoded RGB32, then verify the
    // exact negotiated output format and reject subsequent type changes.
    ComPtr<IMFMediaType> native;
    hr=reader->GetNativeMediaType(video,0,&native);if(FAILED(hr))return hr;
    UINT32 native_w=0,native_h=0;
    hr=video_frame_layout(native.Get(),max_decoded_bytes,native_w,native_h,false);if(FAILED(hr))return hr;
    ComPtr<IMFMediaType> wanted;
    hr=MFCreateMediaType(&wanted);if(FAILED(hr))return hr;
    hr=wanted->SetGUID(MF_MT_MAJOR_TYPE,MFMediaType_Video);if(FAILED(hr))return hr;
    hr=wanted->SetGUID(MF_MT_SUBTYPE,MFVideoFormat_RGB32);if(FAILED(hr))return hr;
    hr=reader->SetCurrentMediaType(video,nullptr,wanted.Get());if(FAILED(hr))return hr;
    ComPtr<IMFMediaType> actual;
    hr=reader->GetCurrentMediaType(video,&actual);if(FAILED(hr))return hr;
    UINT32 w=0,h=0;
    hr=video_frame_layout(actual.Get(),max_decoded_bytes,w,h,true);if(FAILED(hr))return hr;

    // Bounded attempts; only first actual nonempty decoded frame, not an
    // approximate timestamp or a fabricated blank. Parent hard deadline still
    // mandatory because one synchronous ReadSample may block.
    for(unsigned attempt=0;attempt<64;++attempt){
        DWORD index=0,flags=0;LONGLONG stamp=0;
        ComPtr<IMFSample> sample;
        hr=reader->ReadSample(video,0,&index,&flags,&stamp,&sample);
        if(FAILED(hr))return hr;
        if(flags&(MF_SOURCE_READERF_ERROR|MF_SOURCE_READERF_NATIVEMEDIATYPECHANGED))return kInvalidData;
        if(flags&MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED){
            ComPtr<IMFMediaType> updated;
            hr=reader->GetCurrentMediaType(video,&updated);if(FAILED(hr))return hr;
            UINT32 upd_w=0,upd_h=0;
            hr=video_frame_layout(updated.Get(),max_decoded_bytes,upd_w,upd_h,true);
            if(FAILED(hr))return kInvalidData;
            // H.264 MFT aligns decoded RGB32 height/width up to 16-pixel macroblocks
            // (e.g. 640x360 -> 640x368, 1920x1080 -> 1920x1088); reject arbitrary jumps.
            if(upd_w<native_w||upd_w>native_w+15u||upd_h<native_h||upd_h>native_h+15u)return kInvalidData;
            w=upd_w;h=upd_h;
        }
        if(sample){
            ComPtr<IMFMediaType> check;
            hr=reader->GetCurrentMediaType(video,&check);if(FAILED(hr))return hr;
            UINT32 now_w=0,now_h=0;
            hr=video_frame_layout(check.Get(),max_decoded_bytes,now_w,now_h,true);
            if(FAILED(hr)||now_w!=w||now_h!=h)return kInvalidData;
            std::vector<std::uint8_t> frame;
            hr=copy_video_rgb32(sample.Get(),check.Get(),w,h,max_decoded_bytes,frame);
            if(FAILED(hr))return hr;
            if(!frame.empty()){
                const UINT32 vis_w=std::min(native_w,w),vis_h=std::min(native_h,h);
                if(vis_w==w&&vis_h==h)return encode_video_rgb32(frame,w,h,edge,png);
                std::vector<std::uint8_t> cropped(std::size_t(vis_w)*std::size_t(vis_h)*4u);
                for(UINT32 ry=0;ry<vis_h;++ry){
                    std::memcpy(cropped.data()+std::size_t(ry)*std::size_t(vis_w)*4u,
                                frame.data()+std::size_t(ry)*std::size_t(w)*4u,
                                std::size_t(vis_w)*4u);
                }
                return encode_video_rgb32(cropped,vis_w,vis_h,edge,png);
            }
        }
        if(flags&MF_SOURCE_READERF_ENDOFSTREAM)break;
    }
    return kInvalidData;
}

HRESULT render_bound_mp4_stage(HANDLE private_verified_read_handle,
                               const FileIdentity& expected,
                               std::wstring_view trusted_extension,
                               std::uint64_t max_source_bytes,
                               std::uint64_t max_decoded_bytes,UINT edge,
                               std::vector<std::uint8_t>& png) noexcept {
    png.clear();
    if(trusted_extension!=L"mp4"&&trusted_extension!=L"MP4")return kUnsupported;
    if(edge<kMinEdge||edge>kMaxEdge||!max_source_bytes||!max_decoded_bytes||
       !expected.length||expected.length>max_source_bytes)return E_INVALIDARG;
    APTTYPE apartment{};APTTYPEQUALIFIER qualifier{};
    if(FAILED(CoGetApartmentType(&apartment,&qualifier))||apartment!=APTTYPE_MTA)return kUnsupported;
    try{
        FileIdentity before{};
        if(FAILED(file_identity(private_verified_read_handle,before))||!same(before,expected))return kInvalidData;
        UniqueHandle lease(duplicate_authorized_read_stage(private_verified_read_handle));
        if(!lease||lease.get()==INVALID_HANDLE_VALUE)return kInvalidData;
        FileIdentity reopened{};
        if(FAILED(file_identity(lease.get(),reopened))||!same(reopened,expected))return kInvalidData;
        ComPtr<IStream> source;source.Attach(new(std::nothrow) ReadOnlyStage(std::move(lease),reopened));
        if(!source)return E_OUTOFMEMORY;
        std::vector<std::uint8_t> staged;
        const auto hr=render_mp4_stream(source.Get(),max_decoded_bytes,edge,staged);
        if(FAILED(hr))return hr;
        FileIdentity after{};
        if(FAILED(file_identity(private_verified_read_handle,after))||!same(after,expected))return kInvalidData;
        png=std::move(staged);return S_OK;
    }catch(const std::bad_alloc&){png.clear();return E_OUTOFMEMORY;}
     catch(...){png.clear();return E_UNEXPECTED;}
}

// ---- Bounded OOXML (DOCX / XLSX / PPTX) renderer --------------------------
// Runs strictly inside the zero-capability AppContainer over the duplicated
// ReadOnlyStage IStream handle: no file path opens, no Shell/COM out-of-proc
// dispatch, no DTD/XXE, bounded raw Deflate + CRC-32 + cumulative decoded byte
// budget, and pure GDI + WIC 2x-supersampled rasterization.

static std::uint32_t ooxml_u16(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8);
}
static std::uint32_t ooxml_u32(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) |
           (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}
static std::uint32_t ooxml_crc32(const std::uint8_t* data, std::size_t len) noexcept {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (unsigned b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

struct HuffTable {
    static constexpr unsigned kMaxBits = 15;
    std::array<std::uint16_t, kMaxBits + 1> count{};
    std::array<std::uint16_t, 320> symbol{};
    bool build(const std::uint8_t* lengths, unsigned n) noexcept {
        if (n > symbol.size()) return false;
        count.fill(0);
        for (unsigned i = 0; i < n; ++i) {
            if (lengths[i] > kMaxBits) return false;
            if (lengths[i]) ++count[lengths[i]];
        }
        std::uint32_t left = 1;
        for (unsigned bits = 1; bits <= kMaxBits; ++bits) {
            left <<= 1;
            if (count[bits] > left) return false;
            left -= count[bits];
        }
        std::array<std::uint16_t, kMaxBits + 1> offs{};
        std::uint16_t acc = 0;
        for (unsigned bits = 1; bits <= kMaxBits; ++bits) {
            offs[bits] = acc;
            acc = static_cast<std::uint16_t>(acc + count[bits]);
        }
        for (unsigned i = 0; i < n; ++i) {
            if (lengths[i]) symbol[offs[lengths[i]]++] = static_cast<std::uint16_t>(i);
        }
        return true;
    }
};

struct BitReader {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0, pos = 0;
    std::uint32_t bitbuf = 0;
    unsigned bitcnt = 0;
    bool bits(unsigned n, std::uint32_t& out) noexcept {
        while (bitcnt < n) {
            if (pos >= size) return false;
            bitbuf |= std::uint32_t(data[pos++]) << bitcnt;
            bitcnt += 8;
        }
        out = bitbuf & ((1u << n) - 1u);
        bitbuf >>= n;
        bitcnt -= n;
        return true;
    }
    void align_byte() noexcept {
        bitbuf = 0;
        bitcnt = 0;
    }
    bool decode(const HuffTable& t, unsigned& out) noexcept {
        std::int32_t code = 0, first = 0, index = 0;
        for (unsigned len = 1; len <= HuffTable::kMaxBits; ++len) {
            std::uint32_t b = 0;
            if (!bits(1, b)) return false;
            code |= static_cast<std::int32_t>(b);
            const std::int32_t c = t.count[len];
            if (code - c < first) {
                out = t.symbol[static_cast<std::size_t>(index + (code - first))];
                return true;
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        return false;
    }
};

static bool inflate_raw(const std::uint8_t* src, std::size_t src_len,
                        std::size_t expected_len, std::vector<std::uint8_t>& out) {
    static constexpr std::uint16_t kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static constexpr std::uint8_t kLenExtra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static constexpr std::uint16_t kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static constexpr std::uint8_t kDistExtra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    static constexpr std::uint8_t kClOrder[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};

    out.clear();
    out.reserve(expected_len);
    BitReader br{src, src_len, 0, 0, 0};
    std::uint32_t bfinal = 0;
    do {
        std::uint32_t btype = 0;
        if (!br.bits(1, bfinal) || !br.bits(2, btype) || btype == 3) return false;
        if (btype == 0) {
            br.align_byte();
            if (br.pos + 4 > br.size) return false;
            const std::uint32_t len = ooxml_u16(br.data + br.pos);
            const std::uint32_t nlen = ooxml_u16(br.data + br.pos + 2);
            br.pos += 4;
            if ((len ^ 0xFFFFu) != nlen || br.pos + len > br.size || out.size() + len > expected_len) return false;
            out.insert(out.end(), br.data + br.pos, br.data + br.pos + len);
            br.pos += len;
        } else {
            HuffTable lit_tab{}, dist_tab{};
            if (btype == 1) {
                std::array<std::uint8_t, 288> ll{};
                for (unsigned i = 0; i <= 143; ++i) ll[i] = 8;
                for (unsigned i = 144; i <= 255; ++i) ll[i] = 9;
                for (unsigned i = 256; i <= 279; ++i) ll[i] = 7;
                for (unsigned i = 280; i <= 287; ++i) ll[i] = 8;
                std::array<std::uint8_t, 30> dl{};
                dl.fill(5);
                if (!lit_tab.build(ll.data(), 288) || !dist_tab.build(dl.data(), 30)) return false;
            } else {
                std::uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (!br.bits(5, hlit) || !br.bits(5, hdist) || !br.bits(4, hclen)) return false;
                hlit += 257;
                hdist += 1;
                hclen += 4;
                if (hlit > 286 || hdist > 30) return false;
                std::array<std::uint8_t, 19> cl_len{};
                for (unsigned i = 0; i < hclen; ++i) {
                    std::uint32_t v = 0;
                    if (!br.bits(3, v)) return false;
                    cl_len[kClOrder[i]] = static_cast<std::uint8_t>(v);
                }
                HuffTable cl_tab{};
                if (!cl_tab.build(cl_len.data(), 19)) return false;
                std::array<std::uint8_t, 320> lengths{};
                const unsigned total = hlit + hdist;
                unsigned idx = 0;
                while (idx < total) {
                    unsigned sym = 0;
                    if (!br.decode(cl_tab, sym)) return false;
                    if (sym < 16) {
                        lengths[idx++] = static_cast<std::uint8_t>(sym);
                    } else {
                        std::uint32_t rep = 0;
                        std::uint8_t val = 0;
                        if (sym == 16) {
                            if (idx == 0 || !br.bits(2, rep)) return false;
                            rep += 3;
                            val = lengths[idx - 1];
                        } else if (sym == 17) {
                            if (!br.bits(3, rep)) return false;
                            rep += 3;
                        } else if (sym == 18) {
                            if (!br.bits(7, rep)) return false;
                            rep += 11;
                        } else {
                            return false;
                        }
                        if (idx + rep > total) return false;
                        for (unsigned k = 0; k < rep; ++k) lengths[idx++] = val;
                    }
                }
                if (lengths[256] == 0) return false;
                if (!lit_tab.build(lengths.data(), hlit) ||
                    !dist_tab.build(lengths.data() + hlit, hdist)) return false;
            }
            for (;;) {
                unsigned sym = 0;
                if (!br.decode(lit_tab, sym)) return false;
                if (sym < 256) {
                    if (out.size() >= expected_len) return false;
                    out.push_back(static_cast<std::uint8_t>(sym));
                } else if (sym == 256) {
                    break;
                } else {
                    sym -= 257;
                    if (sym >= 29) return false;
                    std::uint32_t extra = 0;
                    if (!br.bits(kLenExtra[sym], extra)) return false;
                    const std::size_t match_len = std::size_t(kLenBase[sym]) + extra;
                    unsigned dsym = 0;
                    if (!br.decode(dist_tab, dsym) || dsym >= 30) return false;
                    std::uint32_t dextra = 0;
                    if (!br.bits(kDistExtra[dsym], dextra)) return false;
                    const std::size_t dist = std::size_t(kDistBase[dsym]) + dextra;
                    if (dist == 0 || dist > out.size() || out.size() + match_len > expected_len) return false;
                    for (std::size_t k = 0; k < match_len; ++k) {
                        const std::uint8_t b = out[out.size() - dist];
                        out.push_back(b);
                    }
                }
            }
        }
    } while (!bfinal);
    return out.size() == expected_len;
}

static bool normalize_zip_path(std::string_view raw, std::string& normalized) {
    normalized.clear();
    std::vector<std::string_view> parts;
    std::size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && (raw[i] == '/' || raw[i] == '\\')) ++i;
        if (i >= raw.size()) break;
        std::size_t j = i;
        while (j < raw.size() && raw[j] != '/' && raw[j] != '\\') {
            if (static_cast<unsigned char>(raw[j]) < 0x20) return false;
            ++j;
        }
        const auto seg = raw.substr(i, j - i);
        if (seg == "..") {
            if (parts.empty()) return false;
            parts.pop_back();
        } else if (seg != ".") {
            parts.push_back(seg);
        }
        i = j;
    }
    if (parts.empty()) return false;
    for (std::size_t k = 0; k < parts.size(); ++k) {
        if (k) normalized.push_back('/');
        for (char c : parts[k]) {
            normalized.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
        }
    }
    return normalized.size() <= 260;
}

static bool stream_read_at(IStream* s, std::uint64_t offset, void* dst, std::size_t len) noexcept {
    if (!s) return false;
    if (!len) return true;
    if (len > ULONG_MAX || offset > static_cast<std::uint64_t>(LLONG_MAX)) return false;
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    ULARGE_INTEGER actual{};
    if (FAILED(s->Seek(pos, STREAM_SEEK_SET, &actual)) || actual.QuadPart != offset) return false;
    ULONG got = 0;
    return SUCCEEDED(s->Read(dst, static_cast<ULONG>(len), &got)) && got == static_cast<ULONG>(len);
}

class OoxmlArchive {
public:
    struct Entry {
        std::string name;
        std::uint16_t flags = 0, method = 0;
        std::uint32_t crc32 = 0, comp_size = 0, uncomp_size = 0, local_offset = 0;
    };
    bool open(IStream* stream, std::uint64_t file_len, std::uint64_t decoded_budget) {
        stream_ = stream;
        file_len_ = file_len;
        remaining_budget_ = decoded_budget;
        entries_.clear();
        if (!stream || file_len < 22 || !decoded_budget) return false;
        const std::size_t tail_len = static_cast<std::size_t>(std::min<std::uint64_t>(file_len, 65557ull));
        const std::uint64_t tail_off = file_len - tail_len;
        std::vector<std::uint8_t> tail(tail_len);
        if (!stream_read_at(stream, tail_off, tail.data(), tail_len)) return false;
        std::size_t eocd = SIZE_MAX;
        for (std::size_t p = tail_len - 22; ; --p) {
            if (ooxml_u32(tail.data() + p) == 0x06054B50u) {
                const std::uint32_t comment_len = ooxml_u16(tail.data() + p + 20);
                if (p + 22 + comment_len == tail_len) { eocd = p; break; }
            }
            if (p == 0) break;
        }
        if (eocd == SIZE_MAX) return false;
        const std::uint32_t total_entries = ooxml_u16(tail.data() + eocd + 10);
        const std::uint32_t cd_size = ooxml_u32(tail.data() + eocd + 12);
        const std::uint32_t cd_offset = ooxml_u32(tail.data() + eocd + 16);
        if (!total_entries || total_entries > 2048 || !cd_size || cd_size > 4u * 1024u * 1024u) return false;
        if (std::uint64_t(cd_offset) + std::uint64_t(cd_size) > tail_off + eocd) return false;
        std::vector<std::uint8_t> cd(cd_size);
        if (!stream_read_at(stream, cd_offset, cd.data(), cd_size)) return false;
        std::size_t at = 0;
        entries_.reserve(total_entries);
        for (std::uint32_t i = 0; i < total_entries; ++i) {
            if (at + 46 > cd.size() || ooxml_u32(cd.data() + at) != 0x02014B50u) return false;
            Entry e{};
            e.flags = static_cast<std::uint16_t>(ooxml_u16(cd.data() + at + 8));
            e.method = static_cast<std::uint16_t>(ooxml_u16(cd.data() + at + 10));
            e.crc32 = ooxml_u32(cd.data() + at + 16);
            e.comp_size = ooxml_u32(cd.data() + at + 20);
            e.uncomp_size = ooxml_u32(cd.data() + at + 24);
            const std::uint32_t nlen = ooxml_u16(cd.data() + at + 28);
            const std::uint32_t xlen = ooxml_u16(cd.data() + at + 30);
            const std::uint32_t clen = ooxml_u16(cd.data() + at + 32);
            e.local_offset = ooxml_u32(cd.data() + at + 42);
            if (at + 46 + nlen + xlen + clen > cd.size()) return false;
            const std::string_view raw_name(reinterpret_cast<const char*>(cd.data() + at + 46), nlen);
            at += 46 + nlen + xlen + clen;
            if (!raw_name.empty() && raw_name.back() != '/' && raw_name.back() != '\\') {
                if (!normalize_zip_path(raw_name, e.name)) return false;
                entries_.push_back(std::move(e));
            }
        }
        return at == cd.size() && has("[content_types].xml");
    }
    bool has(std::string_view raw_path) const {
        std::string key;
        if (!normalize_zip_path(raw_path, key)) return false;
        for (const auto& e : entries_) if (e.name == key) return true;
        return false;
    }
    const std::vector<Entry>& entries() const noexcept { return entries_; }
    bool extract(std::string_view raw_path, std::vector<std::uint8_t>& out) {
        out.clear();
        std::string key;
        if (!normalize_zip_path(raw_path, key)) return false;
        const Entry* found = nullptr;
        for (const auto& e : entries_) if (e.name == key) { found = &e; break; }
        if (!found) return false;
        if ((found->flags & 0x0041u) != 0) return false; // encrypted ZIP forbidden
        if (found->method != 0 && found->method != 8) return false;
        if (found->comp_size == 0xFFFFFFFFu || found->uncomp_size == 0xFFFFFFFFu) return false;
        if (found->uncomp_size > remaining_budget_ || found->uncomp_size > 16u * 1024u * 1024u) return false;
        if (std::uint64_t(found->local_offset) + 30 > file_len_) return false;
        std::uint8_t lfh[30]{};
        if (!stream_read_at(stream_, found->local_offset, lfh, 30) || ooxml_u32(lfh) != 0x04034B50u) return false;
        const std::uint32_t ln = ooxml_u16(lfh + 26), lx = ooxml_u16(lfh + 28);
        const std::uint64_t data_off = std::uint64_t(found->local_offset) + 30 + ln + lx;
        if (data_off + found->comp_size > file_len_) return false;
        std::vector<std::uint8_t> comp(found->comp_size);
        if (!stream_read_at(stream_, data_off, comp.data(), comp.size())) return false;
        if (found->method == 0) {
            if (found->comp_size != found->uncomp_size) return false;
            out = std::move(comp);
        } else {
            if (!inflate_raw(comp.data(), comp.size(), found->uncomp_size, out)) return false;
        }
        if (ooxml_crc32(out.data(), out.size()) != found->crc32) {
            out.clear();
            return false;
        }
        remaining_budget_ -= out.size();
        return true;
    }
private:
    IStream* stream_ = nullptr;
    std::uint64_t file_len_ = 0, remaining_budget_ = 0;
    std::vector<Entry> entries_;
};

// Bounded, DTD-prohibiting UTF-8 XML tree parser for OOXML parts.
struct XmlAttr { std::string name, value; };
struct XmlNode {
    std::string name; // local name (after ':')
    std::vector<XmlAttr> attrs;
    std::string text;
    std::vector<XmlNode> children;
    std::string_view attr(std::string_view key) const noexcept {
        for (const auto& a : attrs) if (a.name == key) return a.value;
        return {};
    }
    const XmlNode* child(std::string_view n) const noexcept {
        for (const auto& c : children) if (c.name == n) return &c;
        return nullptr;
    }
};

static std::string xml_local_name(std::string_view qn) {
    const auto c = qn.rfind(':');
    return std::string(c == std::string_view::npos ? qn : qn.substr(c + 1));
}
static void append_utf8_codepoint(std::string& out, std::uint32_t cp) {
    if (cp == 0 || (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) cp = 0xFFFD;
    if (cp < 0x80) out.push_back(static_cast<char>(cp));
    else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}
static std::string xml_unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '&') { out.push_back(s[i]); continue; }
        const auto semi = s.find(';', i + 1);
        if (semi == std::string_view::npos || semi - i > 16) { out.push_back('&'); continue; }
        const auto ent = s.substr(i + 1, semi - i - 1);
        i = semi;
        if (ent == "amp") out.push_back('&');
        else if (ent == "lt") out.push_back('<');
        else if (ent == "gt") out.push_back('>');
        else if (ent == "quot") out.push_back('"');
        else if (ent == "apos") out.push_back('\'');
        else if (ent.size() >= 2 && ent[0] == '#') {
            std::uint32_t cp = 0;
            bool ok = true;
            if (ent[1] == 'x' || ent[1] == 'X') {
                if (ent.size() < 3) ok = false;
                for (std::size_t k = 2; k < ent.size() && ok; ++k) {
                    char c = ent[k];
                    std::uint32_t d = (c >= '0' && c <= '9') ? (c - '0') :
                        (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
                        (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : 99u;
                    if (d > 15 || cp > 0x10FFFFu) ok = false;
                    else cp = (cp << 4) | d;
                }
            } else {
                for (std::size_t k = 1; k < ent.size() && ok; ++k) {
                    char c = ent[k];
                    if (c < '0' || c > '9' || cp > 0x10FFFFu) ok = false;
                    else cp = cp * 10u + std::uint32_t(c - '0');
                }
            }
            if (ok) append_utf8_codepoint(out, cp);
        }
    }
    return out;
}
static std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

static bool parse_ooxml_xml(const std::vector<std::uint8_t>& raw, XmlNode& root_out) {
    std::string_view s(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (s.size() >= 3 && static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB && static_cast<unsigned char>(s[2]) == 0xBF) {
        s.remove_prefix(3);
    }
    auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    auto is_name = [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') ||
               c == '_' || c == '-' || c == '.' || c == ':' || u >= 0x80;
    };
    XmlNode virtual_root{};
    std::vector<XmlNode*> stack;
    stack.push_back(&virtual_root);
    std::size_t i = 0, nodes = 0;
    while (i < s.size()) {
        const auto lt = s.find('<', i);
        if (lt == std::string_view::npos) {
            if (stack.size() > 1) stack.back()->text += xml_unescape(s.substr(i));
            break;
        }
        if (lt > i && stack.size() > 1) {
            stack.back()->text += xml_unescape(s.substr(i, lt - i));
        }
        i = lt;
        if (i + 1 >= s.size()) return false;
        if (s.substr(i, 4) == "<!--") {
            const auto end = s.find("-->", i + 4);
            if (end == std::string_view::npos) return false;
            i = end + 3;
            continue;
        }
        if (s.substr(i, 9) == "<![CDATA[") {
            const auto end = s.find("]]>", i + 9);
            if (end == std::string_view::npos) return false;
            if (stack.size() > 1) stack.back()->text.append(s.substr(i + 9, end - (i + 9)));
            i = end + 3;
            continue;
        }
        if (s.substr(i, 2) == "<?") {
            const auto end = s.find("?>", i + 2);
            if (end == std::string_view::npos) return false;
            i = end + 2;
            continue;
        }
        if (s.substr(i, 2) == "<!") {
            // Prohibit DOCTYPE / ENTITY declarations strictly (zero XXE/billion-laughs surface).
            return false;
        }
        if (s[i + 1] == '/') {
            i += 2;
            const std::size_t ns = i;
            while (i < s.size() && is_name(s[i])) ++i;
            const auto close_local = xml_local_name(s.substr(ns, i - ns));
            while (i < s.size() && is_ws(s[i])) ++i;
            if (i >= s.size() || s[i] != '>' || stack.size() <= 1 || stack.back()->name != close_local) return false;
            ++i;
            stack.pop_back();
            continue;
        }
        ++i;
        const std::size_t ns = i;
        while (i < s.size() && is_name(s[i])) ++i;
        if (i == ns || ++nodes > 48000 || stack.size() > 96) return false;
        XmlNode elem{};
        elem.name = xml_local_name(s.substr(ns, i - ns));
        bool self_close = false;
        while (i < s.size()) {
            while (i < s.size() && is_ws(s[i])) ++i;
            if (i >= s.size()) return false;
            if (s[i] == '>') { ++i; break; }
            if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '>') { self_close = true; i += 2; break; }
            const std::size_t as = i;
            while (i < s.size() && is_name(s[i])) ++i;
            if (i == as) return false;
            const auto aname = xml_local_name(s.substr(as, i - as));
            while (i < s.size() && is_ws(s[i])) ++i;
            if (i >= s.size() || s[i] != '=') return false;
            ++i;
            while (i < s.size() && is_ws(s[i])) ++i;
            if (i >= s.size() || (s[i] != '"' && s[i] != '\'')) return false;
            const char q = s[i++];
            const auto ve = s.find(q, i);
            if (ve == std::string_view::npos) return false;
            if (elem.attrs.size() < 64) {
                elem.attrs.push_back(XmlAttr{aname, xml_unescape(s.substr(i, ve - i))});
            }
            i = ve + 1;
        }
        stack.back()->children.push_back(std::move(elem));
        if (!self_close) stack.push_back(&stack.back()->children.back());
    }
    if (stack.size() != 1 || virtual_root.children.size() != 1) return false;
    root_out = std::move(virtual_root.children[0]);
    return true;
}

static bool parse_hex_rgb(std::string_view hex, COLORREF& out) noexcept {
    if (hex.size() == 8) hex.remove_prefix(2); // AARRGGBB in xlsx fgColor
    if (hex.size() != 6) return false;
    auto nib = [](char c) -> int {
        return (c >= '0' && c <= '9') ? (c - '0') :
               (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
               (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
    };
    int v[6]{};
    for (int i = 0; i < 6; ++i) { v[i] = nib(hex[static_cast<std::size_t>(i)]); if (v[i] < 0) return false; }
    out = RGB((v[0] << 4) | v[1], (v[2] << 4) | v[3], (v[4] << 4) | v[5]);
    return true;
}
static std::int64_t parse_i64(std::string_view s, std::int64_t fallback = 0) noexcept {
    if (s.empty()) return fallback;
    bool neg = false;
    std::size_t i = 0;
    if (s[0] == '-') { neg = true; i = 1; }
    if (i >= s.size()) return fallback;
    std::int64_t v = 0;
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') break;
        if (v > (LLONG_MAX - 9) / 10) return fallback;
        v = v * 10 + (s[i] - '0');
    }
    return neg ? -v : v;
}

class MemoryReadStream final : public IStream {
public:
    explicit MemoryReadStream(const std::vector<std::uint8_t>& b) : data_(b) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** p) override {
        if (!p) return E_POINTER;
        *p = nullptr;
        if (iid != IID_IUnknown && iid != IID_ISequentialStream && iid != IID_IStream) return E_NOINTERFACE;
        *p = static_cast<IStream*>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { const ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE Read(void* p, ULONG count, ULONG* got) override {
        if (got) *got = 0;
        if (count && !p) return STG_E_INVALIDPOINTER;
        const auto avail = pos_ < data_.size() ? data_.size() - pos_ : 0;
        const auto n = std::min<std::uint64_t>(count, avail);
        if (n) std::memcpy(p, data_.data() + static_cast<std::size_t>(pos_), static_cast<std::size_t>(n));
        pos_ += n; if (got) *got = static_cast<ULONG>(n);
        return n == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG* w) override { if (w) *w = 0; return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER d, DWORD origin, ULARGE_INTEGER* r) override {
        std::uint64_t at = 0;
        if (!bounded_seek(pos_, data_.size(), data_.size(), d, origin, at)) return STG_E_INVALIDFUNCTION;
        pos_ = at; if (r) r->QuadPart = at; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER) override { return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG* s, DWORD) override {
        if (!s) return E_POINTER; *s = {}; s->type = STGTY_STREAM; s->cbSize.QuadPart = data_.size(); s->grfMode = STGM_READ; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IStream** p) override { if (p) *p = nullptr; return E_NOTIMPL; }
private:
    std::atomic<ULONG> refs_{1};
    const std::vector<std::uint8_t>& data_;
    std::uint64_t pos_ = 0;
};

struct SupersampledCanvas {
    UINT out_w = 0, out_h = 0, w = 0, h = 0;
    HDC dc = nullptr;
    HBITMAP dib = nullptr;
    HGDIOBJ old_bmp = nullptr;
    std::uint8_t* bits = nullptr;
    ~SupersampledCanvas() {
        if (dc && old_bmp) SelectObject(dc, old_bmp);
        if (dib) DeleteObject(dib);
        if (dc) DeleteDC(dc);
    }
    bool create(UINT target_w, UINT target_h) noexcept {
        if (!target_w || !target_h || target_w > kMaxEdge || target_h > kMaxEdge) return false;
        out_w = target_w; out_h = target_h;
        w = target_w * 2u; h = target_h * 2u;
        dc = CreateCompatibleDC(nullptr);
        if (!dc) return false;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = static_cast<LONG>(w);
        bmi.bmiHeader.biHeight = -static_cast<LONG>(h); // top-down BGRX
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* pv = nullptr;
        dib = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &pv, nullptr, 0);
        if (!dib || !pv) return false;
        bits = static_cast<std::uint8_t*>(pv);
        old_bmp = SelectObject(dc, dib);
        SetBkMode(dc, TRANSPARENT);
        return true;
    }
    void fill_rect(int x, int y, int rw, int rh, COLORREF color) noexcept {
        if (rw <= 0 || rh <= 0) return;
        HBRUSH br = CreateSolidBrush(color);
        if (!br) return;
        HGDIOBJ old = SelectObject(dc, br);
        PatBlt(dc, x, y, rw, rh, PATCOPY);
        SelectObject(dc, old);
        DeleteObject(br);
    }
    void stroke_rect(int x, int y, int rw, int rh, int pw, COLORREF color) noexcept {
        fill_rect(x, y, rw, pw, color);
        fill_rect(x, y + rh - pw, rw, pw, color);
        fill_rect(x, y, pw, rh, color);
        fill_rect(x + rw - pw, y, pw, rh, color);
    }
    HFONT make_font(int px, bool bold, bool italic) noexcept {
        return CreateFontW(-std::max(8, px), 0, 0, 0, bold ? FW_BOLD : FW_NORMAL,
            italic ? TRUE : FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
    }
    void draw_clipped_text(const std::wstring& txt, int x, int y, const RECT& clip,
                           int px, bool bold, bool italic, COLORREF color, int align = 0) noexcept {
        if (txt.empty() || clip.right <= clip.left || clip.bottom <= clip.top) return;
        HFONT f = make_font(px, bold, italic);
        if (!f) return;
        HGDIOBJ old = SelectObject(dc, f);
        SetTextColor(dc, color);
        SIZE sz{};
        GetTextExtentPoint32W(dc, txt.data(), static_cast<int>(txt.size()), &sz);
        int dx = x;
        if (align == 1) dx = clip.left + std::max(0, (int(clip.right - clip.left) - int(sz.cx)) / 2);
        else if (align == 2) dx = std::max(int(clip.left), int(clip.right) - int(sz.cx) - 2);
        ExtTextOutW(dc, dx, y, ETO_CLIPPED, &clip, txt.data(), static_cast<UINT>(txt.size()), nullptr);
        SelectObject(dc, old);
        DeleteObject(f);
    }
    int draw_wrapped_paragraph(const std::wstring& txt, int left, int top, int right, int bottom,
                               int px, bool bold, bool italic, COLORREF color, int align = 0) noexcept {
        if (txt.empty() || right <= left + 4 || top >= bottom) return top;
        HFONT f = make_font(px, bold, italic);
        if (!f) return top;
        HGDIOBJ old = SelectObject(dc, f);
        SetTextColor(dc, color);
        const int line_h = std::max(10, (px * 13) / 10);
        const int max_w = right - left;
        std::size_t pos = 0;
        int cy = top;
        while (pos < txt.size() && cy + px <= bottom) {
            if (txt[pos] == L'\n') { ++pos; cy += line_h; continue; }
            std::size_t best = 1, last_space = 0;
            for (std::size_t len = 1; pos + len <= txt.size() && len <= 240; ++len) {
                if (txt[pos + len - 1] == L'\n') { best = len - 1; break; }
                if (txt[pos + len - 1] == L' ') last_space = len;
                SIZE sz{};
                if (!GetTextExtentPoint32W(dc, txt.data() + pos, static_cast<int>(len), &sz)) break;
                if (sz.cx > max_w) {
                    if (last_space > 0 && last_space < len) best = last_space;
                    break;
                }
                best = len;
            }
            if (best > 0) {
                SIZE sz{};
                GetTextExtentPoint32W(dc, txt.data() + pos, static_cast<int>(best), &sz);
                RECT clip{left, cy, right, std::min(bottom, cy + line_h + 4)};
                int dx = left;
                if (align == 1) dx = left + std::max(0, (max_w - int(sz.cx)) / 2);
                else if (align == 2) dx = std::max(left, right - int(sz.cx));
                ExtTextOutW(dc, dx, cy, ETO_CLIPPED, &clip, txt.data() + pos, static_cast<UINT>(best), nullptr);
            }
            pos += std::max<std::size_t>(1, best);
            if (pos < txt.size() && txt[pos] == L'\n') ++pos;
            cy += line_h;
        }
        SelectObject(dc, old);
        DeleteObject(f);
        return cy;
    }
    void draw_embedded_image(const std::vector<std::uint8_t>& img, int dx, int dy, int dw, int dh) noexcept {
        if (img.empty() || dw <= 2 || dh <= 2 || dx >= int(w) || dy >= int(h)) return;
        GdiFlush();
        ComPtr<IWICImagingFactory> factory;
        if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) return;
        ComPtr<IStream> mem;
        mem.Attach(new (std::nothrow) MemoryReadStream(img));
        if (!mem) return;
        ComPtr<IWICBitmapDecoder> dec;
        if (FAILED(factory->CreateDecoderFromStream(mem.Get(), nullptr, WICDecodeMetadataCacheOnDemand, &dec))) return;
        ComPtr<IWICBitmapFrameDecode> frame;
        if (FAILED(dec->GetFrame(0, &frame))) return;
        ComPtr<IWICBitmapScaler> scaler;
        if (FAILED(factory->CreateBitmapScaler(&scaler))) return;
        if (FAILED(scaler->Initialize(frame.Get(), static_cast<UINT>(dw), static_cast<UINT>(dh), WICBitmapInterpolationModeFant))) return;
        ComPtr<IWICFormatConverter> conv;
        if (FAILED(factory->CreateFormatConverter(&conv))) return;
        if (FAILED(conv->Initialize(scaler.Get(), GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) return;
        std::vector<std::uint8_t> src(std::size_t(dw) * std::size_t(dh) * 4u);
        if (FAILED(conv->CopyPixels(nullptr, static_cast<UINT>(dw * 4), static_cast<UINT>(src.size()), src.data()))) return;
        for (int row = 0; row < dh; ++row) {
            const int py = dy + row;
            if (py < 0 || py >= int(h)) continue;
            for (int col = 0; col < dw; ++col) {
                const int px = dx + col;
                if (px < 0 || px >= int(w)) continue;
                const auto* sp = src.data() + (std::size_t(row) * std::size_t(dw) + std::size_t(col)) * 4u;
                auto* dp = bits + (std::size_t(py) * std::size_t(w) + std::size_t(px)) * 4u;
                const unsigned a = sp[3], ia = 255u - a;
                dp[0] = static_cast<std::uint8_t>((sp[0] * a + dp[0] * ia) / 255u);
                dp[1] = static_cast<std::uint8_t>((sp[1] * a + dp[1] * ia) / 255u);
                dp[2] = static_cast<std::uint8_t>((sp[2] * a + dp[2] * ia) / 255u);
            }
        }
    }
    HRESULT encode_png_downsampled(UINT edge, std::vector<std::uint8_t>& png) {
        GdiFlush();
        const std::size_t total = std::size_t(w) * std::size_t(h) * 4u;
        std::vector<std::uint8_t> frame(bits, bits + total);
        for (std::size_t i = 3; i < total; i += 4) frame[i] = 0xFF;
        return encode_video_rgb32(frame, w, h, edge, png);
    }
};

struct RelMap {
    struct Pair { std::string id, target; };
    std::vector<Pair> items;
    void load(OoxmlArchive& zip, std::string_view rels_path, std::string_view base_dir) {
        std::vector<std::uint8_t> raw;
        XmlNode root;
        if (!zip.extract(rels_path, raw) || !parse_ooxml_xml(raw, root)) return;
        for (const auto& c : root.children) {
            if (c.name != "Relationship") continue;
            const auto id = c.attr("Id"), tgt = c.attr("Target");
            if (id.empty() || tgt.empty() || c.attr("TargetMode") == "External") continue;
            std::string combined = (tgt[0] == '/') ? std::string(tgt.substr(1)) : (std::string(base_dir) + "/" + std::string(tgt));
            std::string norm;
            if (normalize_zip_path(combined, norm)) items.push_back(Pair{std::string(id), std::move(norm)});
        }
    }
    std::string resolve(std::string_view id) const {
        for (const auto& p : items) if (p.id == id) return p.target;
        return {};
    }
};

static const XmlNode* find_descendant(const XmlNode& n, std::string_view name, unsigned depth = 0) noexcept {
    if (depth > 24) return nullptr;
    for (const auto& c : n.children) {
        if (c.name == name) return &c;
        if (const auto* r = find_descendant(c, name, depth + 1)) return r;
    }
    return nullptr;
}

static void collect_text_recursive(const XmlNode& n, std::string& out, unsigned depth = 0) {
    if (depth > 24 || out.size() > 8192) return;
    if (n.name == "t") { out += n.text; return; }
    if (n.name == "tab") { out.push_back(' '); return; }
    if (n.name == "br" || n.name == "cr") { out.push_back('\n'); return; }
    for (const auto& c : n.children) collect_text_recursive(c, out, depth + 1);
}

static HRESULT render_docx_archive(OoxmlArchive& zip, UINT edge, std::vector<std::uint8_t>& png) {
    std::vector<std::uint8_t> doc_raw;
    XmlNode doc;
    if (!zip.extract("word/document.xml", doc_raw) || !parse_ooxml_xml(doc_raw, doc) || doc.name != "document") return kInvalidData;
    const XmlNode* body = doc.child("body");
    if (!body) return kInvalidData;
    RelMap rels;
    rels.load(zip, "word/_rels/document.xml.rels", "word");

    double page_w = 12240.0, page_h = 15840.0; // default US Letter in twips
    if (const auto* sect = body->child("sectPr")) {
        if (const auto* sz = sect->child("pgSz")) {
            const auto pw = parse_i64(sz->attr("w"), 12240), ph = parse_i64(sz->attr("h"), 15840);
            if (pw >= 1440 && ph >= 1440) { page_w = double(pw); page_h = double(ph); }
        }
    }
    const double factor = double(edge) / std::max(page_w, page_h);
    const UINT out_w = static_cast<UINT>(std::clamp(std::floor(page_w * factor), 16.0, double(edge)));
    const UINT out_h = static_cast<UINT>(std::clamp(std::floor(page_h * factor), 16.0, double(edge)));
    SupersampledCanvas cv;
    if (!cv.create(out_w, out_h)) return E_OUTOFMEMORY;

    const int W = static_cast<int>(cv.w), H = static_cast<int>(cv.h);
    cv.fill_rect(0, 0, W, H, RGB(248, 250, 252));
    const int pad = std::max(6, W / 24);
    cv.fill_rect(2, 2, W - 4, H - 4, RGB(255, 255, 255));
    cv.stroke_rect(1, 1, W - 2, H - 2, 2, RGB(203, 213, 225));
    cv.fill_rect(2, 2, W - 4, std::max(6, H / 48), RGB(37, 99, 235)); // Word blue document bar

    const int left = pad + 8, right = W - pad - 8, bottom = H - pad - 6;
    int cy = std::max(14, H / 20);
    const double pt_scale = double(W) / (page_w / 20.0); // twips->pt->canvas px

    for (const auto& item : body->children) {
        if (cy >= bottom - 8) break;
        if (item.name == "p") {
            bool bold = false, italic = false;
            int half_pts = 22; // 11pt default
            COLORREF text_col = RGB(30, 41, 59);
            COLORREF bg_col = CLR_INVALID;
            int align = 0;
            if (const auto* ppr = item.child("pPr")) {
                if (const auto* st = ppr->child("pStyle")) {
                    const auto sv = st->attr("val");
                    if (sv.find("Title") != std::string_view::npos || sv == "1") { half_pts = 40; bold = true; text_col = RGB(15, 23, 42); }
                    else if (sv.find("Heading1") != std::string_view::npos || sv == "2") { half_pts = 32; bold = true; text_col = RGB(29, 78, 216); }
                    else if (sv.find("Heading") != std::string_view::npos) { half_pts = 26; bold = true; text_col = RGB(30, 64, 175); }
                }
                if (const auto* jc = ppr->child("jc")) {
                    const auto jv = jc->attr("val");
                    if (jv == "center") align = 1;
                    else if (jv == "right" || jv == "end") align = 2;
                }
                if (const auto* shd = ppr->child("shd")) parse_hex_rgb(shd->attr("fill"), bg_col);
            }
            std::string para_utf8;
            for (const auto& r : item.children) {
                if (r.name == "r") {
                    if (const auto* rpr = r.child("rPr")) {
                        if (const auto* b = rpr->child("b")) { if (b->attr("val") != "0" && b->attr("val") != "false") bold = true; }
                        if (const auto* it = rpr->child("i")) { if (it->attr("val") != "0" && it->attr("val") != "false") italic = true; }
                        if (const auto* sz = rpr->child("sz")) {
                            const auto hp = parse_i64(sz->attr("val"), 0);
                            if (hp >= 10 && hp <= 144) half_pts = std::max(half_pts, static_cast<int>(hp));
                        }
                        if (const auto* col = rpr->child("color")) parse_hex_rgb(col->attr("val"), text_col);
                    }
                    if (const auto* blip = find_descendant(r, "blip")) {
                        const auto target = rels.resolve(blip->attr("embed"));
                        std::vector<std::uint8_t> media;
                        if (!target.empty() && zip.extract(target, media)) {
                            const int iw = std::min(right - left, W / 2);
                            const int ih = std::min(bottom - cy, std::max(24, H / 4));
                            cv.draw_embedded_image(media, left, cy, iw, ih);
                            cy += ih + 6;
                        }
                    }
                    collect_text_recursive(r, para_utf8);
                } else if (r.name == "hyperlink") {
                    collect_text_recursive(r, para_utf8);
                }
            }
            if (para_utf8.empty()) { cy += std::max(4, H / 64); continue; }
            const int px = std::clamp(static_cast<int>(std::round((half_pts * 0.5) * pt_scale * 1.45)), 11, std::max(14, H / 8));
            if (bg_col != CLR_INVALID) cv.fill_rect(left - 2, cy - 1, right - left + 4, px + 6, bg_col);
            cy = cv.draw_wrapped_paragraph(utf8_to_wide(para_utf8), left, cy, right, bottom, px, bold, italic, text_col, align) + std::max(4, px / 3);
        } else if (item.name == "tbl") {
            std::vector<const XmlNode*> rows;
            for (const auto& r : item.children) if (r.name == "tr" && rows.size() < 12) rows.push_back(&r);
            if (rows.empty()) continue;
            std::size_t max_cols = 1;
            for (const auto* r : rows) {
                std::size_t c = 0;
                for (const auto& tc : r->children) if (tc.name == "tc") ++c;
                max_cols = std::max<std::size_t>(max_cols, std::min<std::size_t>(c, 8));
            }
            const int col_w = std::max(16, (right - left) / static_cast<int>(max_cols));
            const int row_h = std::clamp(H / 16, 18, 34);
            const int font_px = std::clamp(row_h - 8, 10, 18);
            for (std::size_t ri = 0; ri < rows.size() && cy + row_h <= bottom; ++ri) {
                std::size_t ci = 0;
                for (const auto& tc : rows[ri]->children) {
                    if (tc.name != "tc" || ci >= max_cols) continue;
                    const int cx = left + static_cast<int>(ci) * col_w;
                    COLORREF fill = (ri == 0) ? RGB(239, 246, 255) : RGB(255, 255, 255);
                    if (const auto* tcpr = tc.child("tcPr")) {
                        if (const auto* shd = tcpr->child("shd")) parse_hex_rgb(shd->attr("fill"), fill);
                    }
                    cv.fill_rect(cx, cy, col_w, row_h, fill);
                    cv.stroke_rect(cx, cy, col_w + 1, row_h + 1, 1, RGB(148, 163, 184));
                    std::string cell_txt;
                    collect_text_recursive(tc, cell_txt);
                    RECT clip{cx + 3, cy + 2, cx + col_w - 2, cy + row_h - 2};
                    cv.draw_clipped_text(utf8_to_wide(cell_txt), cx + 4, cy + (row_h - font_px) / 2, clip,
                                         font_px, ri == 0, false, RGB(15, 23, 42));
                    ++ci;
                }
                cy += row_h;
            }
            cy += 6;
        }
    }
    return cv.encode_png_downsampled(edge, png);
}

static bool parse_xlsx_cell_ref(std::string_view r, int& col_out, int& row_out) noexcept {
    if (r.empty()) return false;
    std::size_t i = 0;
    int col = 0;
    while (i < r.size() && ((r[i] >= 'A' && r[i] <= 'Z') || (r[i] >= 'a' && r[i] <= 'z'))) {
        const int d = (r[i] >= 'a') ? (r[i] - 'a' + 1) : (r[i] - 'A' + 1);
        if (col > 1000) return false;
        col = col * 26 + d;
        ++i;
    }
    if (col <= 0 || i >= r.size()) return false;
    const auto row = parse_i64(r.substr(i), 0);
    if (row <= 0 || row > 1048576) return false;
    col_out = col - 1;
    row_out = static_cast<int>(row - 1);
    return true;
}

static HRESULT render_xlsx_archive(OoxmlArchive& zip, UINT edge, std::vector<std::uint8_t>& png) {
    std::vector<std::uint8_t> wb_raw;
    XmlNode wb;
    if (!zip.extract("xl/workbook.xml", wb_raw) || !parse_ooxml_xml(wb_raw, wb) || wb.name != "workbook") return kInvalidData;
    std::string sheet_name = "Sheet1", sheet_rid;
    if (const auto* sheets = wb.child("sheets")) {
        if (const auto* sh = sheets->child("sheet")) {
            if (!sh->attr("name").empty()) sheet_name = std::string(sh->attr("name"));
            sheet_rid = std::string(sh->attr("id"));
        }
    }
    RelMap rels;
    rels.load(zip, "xl/_rels/workbook.xml.rels", "xl");
    std::string sheet_path = !sheet_rid.empty() ? rels.resolve(sheet_rid) : std::string{};
    if (sheet_path.empty()) sheet_path = "xl/worksheets/sheet1.xml";
    std::vector<std::uint8_t> sh_raw;
    XmlNode sheet;
    if (!zip.extract(sheet_path, sh_raw)) {
        bool found_any = false;
        for (const auto& e : zip.entries()) {
            if (e.name.rfind("xl/worksheets/", 0) == 0 && e.name.size() > 4 &&
                e.name.substr(e.name.size() - 4) == ".xml") {
                if (zip.extract(e.name, sh_raw)) { found_any = true; break; }
            }
        }
        if (!found_any) return kInvalidData;
    }
    if (!parse_ooxml_xml(sh_raw, sheet) || sheet.name != "worksheet") return kInvalidData;

    std::vector<std::wstring> shared;
    {
        std::vector<std::uint8_t> ss_raw;
        XmlNode ss;
        if (zip.extract("xl/sharedstrings.xml", ss_raw) && parse_ooxml_xml(ss_raw, ss)) {
            for (const auto& si : ss.children) {
                if (si.name != "si") continue;
                std::string s;
                collect_text_recursive(si, s);
                shared.push_back(utf8_to_wide(s));
            }
        }
    }
    struct CellStyle { COLORREF bg = CLR_INVALID, fg = RGB(15, 23, 42); bool bold = false; };
    std::vector<CellStyle> xfs;
    {
        std::vector<std::uint8_t> st_raw;
        XmlNode st;
        if (zip.extract("xl/styles.xml", st_raw) && parse_ooxml_xml(st_raw, st)) {
            std::vector<std::pair<bool, COLORREF>> fonts;
            if (const auto* fn = st.child("fonts")) {
                for (const auto& f : fn->children) {
                    if (f.name != "font") continue;
                    bool b = f.child("b") != nullptr;
                    COLORREF col = RGB(15, 23, 42);
                    if (const auto* cn = f.child("color")) parse_hex_rgb(cn->attr("rgb"), col);
                    fonts.emplace_back(b, col);
                }
            }
            std::vector<COLORREF> fills;
            if (const auto* fl = st.child("fills")) {
                for (const auto& f : fl->children) {
                    if (f.name != "fill") continue;
                    COLORREF bg = CLR_INVALID;
                    if (const auto* pf = f.child("patternFill")) {
                        if (pf->attr("patternType") == "solid") {
                            if (const auto* fg = pf->child("fgColor")) parse_hex_rgb(fg->attr("rgb"), bg);
                        }
                    }
                    fills.push_back(bg);
                }
            }
            if (const auto* cx = st.child("cellXfs")) {
                for (const auto& x : cx->children) {
                    if (x.name != "xf") continue;
                    CellStyle cs{};
                    const auto fi = static_cast<std::size_t>(std::max<std::int64_t>(0, parse_i64(x.attr("fontId"), 0)));
                    const auto bi = static_cast<std::size_t>(std::max<std::int64_t>(0, parse_i64(x.attr("fillId"), 0)));
                    if (fi < fonts.size()) { cs.bold = fonts[fi].first; cs.fg = fonts[fi].second; }
                    if (bi < fills.size()) cs.bg = fills[bi];
                    xfs.push_back(cs);
                }
            }
        }
    }

    static constexpr int kCols = 6, kRows = 12;
    struct GridCell { std::wstring text; bool numeric = false; CellStyle style{}; };
    std::array<std::array<GridCell, kCols>, kRows> grid{};
    int max_seen_col = 3, max_seen_row = 5;
    if (const auto* sd = sheet.child("sheetData")) {
        for (const auto& row : sd->children) {
            if (row.name != "row") continue;
            const int fallback_r = static_cast<int>(std::max<std::int64_t>(1, parse_i64(row.attr("r"), 1)) - 1);
            int next_c = 0;
            for (const auto& c : row.children) {
                if (c.name != "c") continue;
                int gc = next_c, gr = fallback_r;
                if (!c.attr("r").empty()) parse_xlsx_cell_ref(c.attr("r"), gc, gr);
                next_c = gc + 1;
                if (gc < 0 || gc >= kCols || gr < 0 || gr >= kRows) continue;
                max_seen_col = std::max(max_seen_col, gc + 1);
                max_seen_row = std::max(max_seen_row, gr + 1);
                auto& dst = grid[static_cast<std::size_t>(gr)][static_cast<std::size_t>(gc)];
                const auto si = static_cast<std::size_t>(std::max<std::int64_t>(0, parse_i64(c.attr("s"), 0)));
                if (si < xfs.size()) dst.style = xfs[si];
                const auto t = c.attr("t");
                if (t == "s") {
                    if (const auto* v = c.child("v")) {
                        const auto idx = static_cast<std::size_t>(std::max<std::int64_t>(0, parse_i64(v->text, -1)));
                        if (idx < shared.size()) dst.text = shared[idx];
                    }
                } else if (t == "inlineStr") {
                    if (const auto* is_n = c.child("is")) {
                        std::string s; collect_text_recursive(*is_n, s); dst.text = utf8_to_wide(s);
                    }
                } else if (const auto* v = c.child("v")) {
                    dst.text = utf8_to_wide(v->text);
                    dst.numeric = (t.empty() || t == "n");
                }
            }
        }
    }

    const UINT out_w = edge;
    const UINT out_h = std::max<UINT>(16u, (edge * 3u) / 4u);
    SupersampledCanvas cv;
    if (!cv.create(out_w, out_h)) return E_OUTOFMEMORY;
    const int W = static_cast<int>(cv.w), H = static_cast<int>(cv.h);
    cv.fill_rect(0, 0, W, H, RGB(255, 255, 255));
    const int top_bar = std::max(14, H / 16);
    const int tab_bar = std::max(22, H / 12);
    cv.fill_rect(0, 0, W, top_bar, RGB(22, 163, 74)); // Excel green header accent

    const int cols = std::clamp(max_seen_col, 3, kCols);
    const int rows = std::clamp(max_seen_row, 5, kRows);
    const int row_hdr_w = std::max(26, W / 14);
    const int col_hdr_h = std::max(20, (H - top_bar - tab_bar) / (rows + 2));
    const int cell_w = std::max(20, (W - row_hdr_w - 2) / cols);
    const int cell_h = std::max(18, (H - top_bar - tab_bar - col_hdr_h) / rows);
    const int font_px = std::clamp(cell_h - 6, 10, 18);

    // Column & row headers
    cv.fill_rect(0, top_bar, W, col_hdr_h, RGB(241, 245, 249));
    cv.fill_rect(0, top_bar, row_hdr_w, H - top_bar - tab_bar, RGB(241, 245, 249));
    for (int c = 0; c < cols; ++c) {
        const int cx = row_hdr_w + c * cell_w;
        cv.stroke_rect(cx, top_bar, cell_w + 1, col_hdr_h + 1, 1, RGB(203, 213, 225));
        wchar_t lbl[2] = {static_cast<wchar_t>(L'A' + c), 0};
        RECT clip{cx + 1, top_bar + 1, cx + cell_w - 1, top_bar + col_hdr_h - 1};
        cv.draw_clipped_text(lbl, cx, top_bar + (col_hdr_h - font_px) / 2, clip, font_px - 1, true, false, RGB(71, 85, 105), 1);
    }
    for (int r = 0; r < rows; ++r) {
        const int ry = top_bar + col_hdr_h + r * cell_h;
        cv.stroke_rect(0, ry, row_hdr_w + 1, cell_h + 1, 1, RGB(203, 213, 225));
        RECT hclip{1, ry + 1, row_hdr_w - 1, ry + cell_h - 1};
        cv.draw_clipped_text(std::to_wstring(r + 1), 0, ry + (cell_h - font_px) / 2, hclip, font_px - 1, false, false, RGB(71, 85, 105), 1);
        for (int c = 0; c < cols; ++c) {
            const int cx = row_hdr_w + c * cell_w;
            const auto& cell = grid[static_cast<std::size_t>(r)][static_cast<std::size_t>(c)];
            COLORREF bg = cell.style.bg;
            if (bg == CLR_INVALID && r == 0 && !cell.text.empty()) bg = RGB(240, 253, 244);
            if (bg != CLR_INVALID) cv.fill_rect(cx, ry, cell_w, cell_h, bg);
            cv.stroke_rect(cx, ry, cell_w + 1, cell_h + 1, 1, RGB(226, 232, 240));
            if (!cell.text.empty()) {
                RECT clip{cx + 3, ry + 1, cx + cell_w - 3, ry + cell_h - 1};
                cv.draw_clipped_text(cell.text, cx + 4, ry + (cell_h - font_px) / 2, clip,
                                     font_px, cell.style.bold || r == 0, false, cell.style.fg, cell.numeric ? 2 : 0);
            }
        }
    }
    // Bottom sheet tab bar
    const int ty = H - tab_bar;
    cv.fill_rect(0, ty, W, tab_bar, RGB(241, 245, 249));
    cv.fill_rect(0, ty, W, 1, RGB(203, 213, 225));
    const int tw = std::min(W - 24, std::max(80, W / 3));
    cv.fill_rect(12, ty + 2, tw, tab_bar - 4, RGB(255, 255, 255));
    cv.fill_rect(12, ty + tab_bar - 4, tw, 3, RGB(22, 163, 74));
    RECT tclip{16, ty + 2, 12 + tw - 4, H - 2};
    cv.draw_clipped_text(utf8_to_wide(sheet_name), 18, ty + (tab_bar - font_px) / 2, tclip, font_px, true, false, RGB(21, 128, 61), 1);
    cv.stroke_rect(0, 0, W, H, 2, RGB(203, 213, 225));
    return cv.encode_png_downsampled(edge, png);
}

static bool extract_drawingml_color(const XmlNode& parent, COLORREF& out) noexcept {
    if (const auto* srgb = find_descendant(parent, "srgbClr")) {
        if (parse_hex_rgb(srgb->attr("val"), out)) return true;
    }
    if (const auto* sch = find_descendant(parent, "schemeClr")) {
        const auto v = sch->attr("val");
        if (v == "dk1" || v == "tx1") { out = RGB(15, 23, 42); return true; }
        if (v == "lt1" || v == "bg1") { out = RGB(255, 255, 255); return true; }
        if (v == "dk2" || v == "tx2") { out = RGB(30, 58, 138); return true; }
        if (v == "lt2" || v == "bg2") { out = RGB(241, 245, 249); return true; }
        if (v == "accent1") { out = RGB(37, 99, 235); return true; }
        if (v == "accent2") { out = RGB(234, 88, 12); return true; }
        if (v == "accent3") { out = RGB(22, 163, 74); return true; }
        if (v == "accent4") { out = RGB(217, 119, 6); return true; }
    }
    return false;
}

static HRESULT render_pptx_archive(OoxmlArchive& zip, UINT edge, std::vector<std::uint8_t>& png) {
    std::vector<std::uint8_t> pres_raw;
    XmlNode pres;
    if (!zip.extract("ppt/presentation.xml", pres_raw) || !parse_ooxml_xml(pres_raw, pres) || pres.name != "presentation") return kInvalidData;
    double sld_cx = 12192000.0, sld_cy = 6858000.0; // default 16:9 widescreen in EMUs
    if (const auto* sz = pres.child("sldSz")) {
        const auto cx = parse_i64(sz->attr("cx"), 12192000), cy = parse_i64(sz->attr("cy"), 6858000);
        if (cx >= 914400 && cy >= 914400) { sld_cx = double(cx); sld_cy = double(cy); }
    }
    std::string slide_rid;
    if (const auto* lst = pres.child("sldIdLst")) {
        if (const auto* sid = lst->child("sldId")) slide_rid = std::string(sid->attr("id"));
    }
    RelMap pres_rels;
    pres_rels.load(zip, "ppt/_rels/presentation.xml.rels", "ppt");
    std::string slide_path = !slide_rid.empty() ? pres_rels.resolve(slide_rid) : std::string{};
    if (slide_path.empty()) slide_path = "ppt/slides/slide1.xml";
    std::vector<std::uint8_t> sld_raw;
    XmlNode sld;
    if (!zip.extract(slide_path, sld_raw)) {
        if (!zip.extract("ppt/slides/slide1.xml", sld_raw)) return kInvalidData;
        slide_path = "ppt/slides/slide1.xml";
    }
    if (!parse_ooxml_xml(sld_raw, sld) || sld.name != "sld") return kInvalidData;

    const auto slash = slide_path.rfind('/');
    const std::string sld_dir = (slash == std::string::npos) ? "ppt/slides" : slide_path.substr(0, slash);
    const std::string sld_leaf = (slash == std::string::npos) ? slide_path : slide_path.substr(slash + 1);
    RelMap sld_rels;
    sld_rels.load(zip, sld_dir + "/_rels/" + sld_leaf + ".rels", sld_dir);

    const double factor = double(edge) / std::max(sld_cx, sld_cy);
    const UINT out_w = static_cast<UINT>(std::clamp(std::floor(sld_cx * factor), 16.0, double(edge)));
    const UINT out_h = static_cast<UINT>(std::clamp(std::floor(sld_cy * factor), 16.0, double(edge)));
    SupersampledCanvas cv;
    if (!cv.create(out_w, out_h)) return E_OUTOFMEMORY;
    const int W = static_cast<int>(cv.w), H = static_cast<int>(cv.h);

    COLORREF bg_col = RGB(255, 255, 255);
    const XmlNode* csld = sld.child("cSld");
    if (!csld) return kInvalidData;
    if (const auto* bg = csld->child("bg")) extract_drawingml_color(*bg, bg_col);
    cv.fill_rect(0, 0, W, H, bg_col);

    const XmlNode* tree = csld->child("spTree");
    if (tree) {
        int auto_slot = 0;
        for (const auto& shape : tree->children) {
            if (shape.name != "sp" && shape.name != "pic" && shape.name != "graphicFrame") continue;
            int sx = W / 12, sy = H / 8 + auto_slot * (H / 4), sw = (W * 5) / 6, sh = H / 3;
            bool has_xfrm = false;
            if (const auto* xfrm = find_descendant(shape, "xfrm")) {
                const auto* off = xfrm->child("off");
                const auto* ext = xfrm->child("ext");
                if (off && ext) {
                    const double ox = double(parse_i64(off->attr("x"), 0));
                    const double oy = double(parse_i64(off->attr("y"), 0));
                    const double ecx = double(parse_i64(ext->attr("cx"), 0));
                    const double ecy = double(parse_i64(ext->attr("cy"), 0));
                    if (ecx > 0 && ecy > 0) {
                        sx = static_cast<int>(std::round(ox / sld_cx * W));
                        sy = static_cast<int>(std::round(oy / sld_cy * H));
                        sw = std::max(4, static_cast<int>(std::round(ecx / sld_cx * W)));
                        sh = std::max(4, static_cast<int>(std::round(ecy / sld_cy * H)));
                        has_xfrm = true;
                    }
                }
            }
            if (!has_xfrm) {
                // Placeholder without explicit slide-level xfrm (e.g. title / subtitle)
                bool is_title = false;
                if (const auto* ph = find_descendant(shape, "ph")) {
                    const auto pt = ph->attr("type");
                    if (pt == "title" || pt == "ctrTitle") is_title = true;
                }
                if (is_title || auto_slot == 0) { sx = W / 12; sy = H / 8; sw = (W * 5) / 6; sh = H / 4; }
                else { sx = W / 12; sy = (H * 2) / 5; sw = (W * 5) / 6; sh = H / 2; }
                ++auto_slot;
            }
            if (shape.name == "pic") {
                if (const auto* blip = find_descendant(shape, "blip")) {
                    const auto target = sld_rels.resolve(blip->attr("embed"));
                    std::vector<std::uint8_t> media;
                    if (!target.empty() && zip.extract(target, media)) {
                        cv.draw_embedded_image(media, sx, sy, sw, sh);
                    }
                }
                continue;
            }
            if (const auto* sppr = shape.child("spPr")) {
                if (const auto* sf = sppr->child("solidFill")) {
                    COLORREF fill{};
                    if (extract_drawingml_color(*sf, fill)) cv.fill_rect(sx, sy, sw, sh, fill);
                }
                if (const auto* ln = sppr->child("ln")) {
                    COLORREF stroke{};
                    if (extract_drawingml_color(*ln, stroke)) cv.stroke_rect(sx, sy, sw, sh, 2, stroke);
                }
            }
            if (const auto* tx = shape.child("txBody")) {
                int cy = sy + 4;
                const double pt_to_px = double(H) / (sld_cy / 12700.0); // 1 pt = 12700 EMUs
                for (const auto& p : tx->children) {
                    if (p.name != "p" || cy >= sy + sh) continue;
                    int align = 0;
                    if (const auto* ppr = p.child("pPr")) {
                        const auto al = ppr->attr("algn");
                        if (al == "ctr") align = 1;
                        else if (al == "r") align = 2;
                    }
                    bool bold = false, italic = false;
                    int hundredth_pt = (auto_slot <= 1 && cy == sy + 4) ? 2800 : 1800;
                    COLORREF tcol = (GetRValue(bg_col) + GetGValue(bg_col) + GetBValue(bg_col) < 360)
                                    ? RGB(248, 250, 252) : RGB(15, 23, 42);
                    std::string line;
                    for (const auto& r : p.children) {
                        if (r.name == "r") {
                            if (const auto* rpr = r.child("rPr")) {
                                if (rpr->attr("b") == "1" || rpr->attr("b") == "true") bold = true;
                                if (rpr->attr("i") == "1" || rpr->attr("i") == "true") italic = true;
                                const auto sz = parse_i64(rpr->attr("sz"), 0);
                                if (sz >= 600 && sz <= 9600) hundredth_pt = static_cast<int>(sz);
                                if (const auto* sf = rpr->child("solidFill")) extract_drawingml_color(*sf, tcol);
                            }
                            collect_text_recursive(r, line);
                        } else if (r.name == "br") {
                            line.push_back('\n');
                        }
                    }
                    if (line.empty()) { cy += 6; continue; }
                    const int px = std::clamp(static_cast<int>(std::round((hundredth_pt / 100.0) * pt_to_px)), 11, std::max(16, H / 4));
                    cy = cv.draw_wrapped_paragraph(utf8_to_wide(line), sx + 6, cy, sx + sw - 6, sy + sh,
                                                   px, bold, italic, tcol, align) + 4;
                }
            }
        }
    }
    cv.stroke_rect(0, 0, W, H, 2, RGB(203, 213, 225));
    return cv.encode_png_downsampled(edge, png);
}

HRESULT render_bound_office_stage(HANDLE private_verified_read_handle,
                                  const FileIdentity& expected,
                                  std::wstring_view trusted_extension,
                                  std::uint64_t max_source_bytes,
                                  std::uint64_t max_decoded_bytes,
                                  UINT edge,
                                  std::vector<std::uint8_t>& png) noexcept {
    png.clear();
    const bool is_docx = (trusted_extension == L"docx" || trusted_extension == L"DOCX");
    const bool is_xlsx = (trusted_extension == L"xlsx" || trusted_extension == L"XLSX");
    const bool is_pptx = (trusted_extension == L"pptx" || trusted_extension == L"PPTX");
    if (!is_docx && !is_xlsx && !is_pptx) return kUnsupported;
    if (edge < kMinEdge || edge > kMaxEdge || !max_source_bytes || !max_decoded_bytes ||
        !expected.length || expected.length > max_source_bytes) return E_INVALIDARG;
    APTTYPE apartment{}; APTTYPEQUALIFIER qualifier{};
    if (FAILED(CoGetApartmentType(&apartment, &qualifier)) || apartment != APTTYPE_MTA) return kUnsupported;
    try {
        FileIdentity before{};
        if (FAILED(file_identity(private_verified_read_handle, before)) || !same(before, expected)) return kInvalidData;
        UniqueHandle lease(duplicate_authorized_read_stage(private_verified_read_handle));
        if (!lease || lease.get() == INVALID_HANDLE_VALUE) return kInvalidData;
        FileIdentity reopened{};
        if (FAILED(file_identity(lease.get(), reopened)) || !same(reopened, expected)) return kInvalidData;
        ComPtr<IStream> source;
        source.Attach(new (std::nothrow) ReadOnlyStage(std::move(lease), reopened));
        if (!source) return E_OUTOFMEMORY;
        OoxmlArchive archive;
        if (!archive.open(source.Get(), reopened.length, max_decoded_bytes)) return kInvalidData;
        std::vector<std::uint8_t> staged;
        const HRESULT hr = is_docx ? render_docx_archive(archive, edge, staged) :
                           is_xlsx ? render_xlsx_archive(archive, edge, staged) :
                                     render_pptx_archive(archive, edge, staged);
        if (FAILED(hr)) return hr;
        if (!png_header_and_end(staged, edge)) return kInvalidData;
        FileIdentity after{};
        if (FAILED(file_identity(private_verified_read_handle, after)) || !same(after, expected)) return kInvalidData;
        png = std::move(staged);
        return S_OK;
    } catch (const std::bad_alloc&) {
        png.clear();
        return E_OUTOFMEMORY;
    } catch (...) {
        png.clear();
        return E_UNEXPECTED;
    }
}
} // namespace cloudsync_resident_renderer_candidate
