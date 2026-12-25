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
        if(flags&(MF_SOURCE_READERF_ERROR|MF_SOURCE_READERF_NATIVEMEDIATYPECHANGED|
                  MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED))return kInvalidData;
        if(sample){
            ComPtr<IMFMediaType> check;
            hr=reader->GetCurrentMediaType(video,&check);if(FAILED(hr))return hr;
            UINT32 now_w=0,now_h=0;
            hr=video_frame_layout(check.Get(),max_decoded_bytes,now_w,now_h,true);
            if(FAILED(hr)||now_w!=w||now_h!=h)return kInvalidData;
            std::vector<std::uint8_t> frame;
            hr=copy_video_rgb32(sample.Get(),check.Get(),w,h,max_decoded_bytes,frame);
            if(FAILED(hr))return hr;
            if(!frame.empty())return encode_video_rgb32(frame,w,h,edge,png);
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
} // namespace cloudsync_resident_renderer_candidate
