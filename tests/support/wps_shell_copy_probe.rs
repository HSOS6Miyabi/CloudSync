// Test-only bindings for ShObjIdl_core.h. Keep the real Shell progress UI
// enabled. No Explorer automation, desktop capture, or cross-process titles.
use super::*;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::AtomicU32;
use windows_sys::core::GUID;

type Ptr = *mut c_void;
type Wide = *const u16;
type Hr = i32;
const UNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const PROGRESS: GUID = GUID::from_u128(0x04b0f1a7_9490_44bc_96e1_4296a31252e2);
const SHELL_ITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);
const FILE_OPERATION: GUID = GUID::from_u128(0x3ad05575_8857_4850_9277_11b85bdb8e09);
const OPERATION_INTERFACE: GUID = GUID::from_u128(0x947aab5f_0a5c_4c13_b4d6_4bf7836fc9f8);

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: Ptr, flags: u32) -> Hr;
    fn CoUninitialize();
    fn CoCreateInstance(class: &GUID, outer: Ptr, context: u32, iid: &GUID, out: *mut Ptr) -> Hr;
}
#[link(name = "shell32")]
extern "system" {
    fn SHCreateItemFromParsingName(path: Wide, bind: Ptr, iid: &GUID, out: *mut Ptr) -> Hr;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
}
#[link(name = "user32")]
extern "system" {
    fn EnumWindows(callback: unsafe extern "system" fn(Ptr, isize) -> i32, data: isize) -> i32;
    fn GetWindowThreadProcessId(window: Ptr, pid: *mut u32) -> u32;
    fn IsWindowVisible(window: Ptr) -> i32;
    fn InternalGetWindowText(window: Ptr, buffer: *mut u16, count: i32) -> i32;
}

// Read only cached caption text. This never sends WM_GETTEXT to a busy STA.
unsafe extern "system" fn caption(window: Ptr, data: isize) -> i32 {
    let mut pid = 0;
    GetWindowThreadProcessId(window, &mut pid);
    if pid != std::process::id() || IsWindowVisible(window) == 0 { return 1; }
    let mut title = [0; 256];
    let n = InternalGetWindowText(window, title.as_mut_ptr(), title.len() as i32);
    if n <= 0 { return 1; }
    let title = String::from_utf16_lossy(&title[..n as usize]);
    if let Some((prefix, _)) = title.split_once(['%', '％']) {
        let number = prefix.trim_end().rsplit(|c: char| !c.is_ascii_digit()).next();
        if let Some(value @ 0..=100) = number.and_then(|s| s.parse::<u32>().ok()) {
            *(data as *mut u32) = value;
            return 0;
        }
    }
    1
}

// One observer for the dialog, no data I/O. Some Windows versions deliver
// UpdateProgress only at the beginning and end of a single-item operation.
fn watch_dialog(start: Instant, stop: &AtomicBool) -> Vec<(u128, u32)> {
    let mut samples = Vec::new();
    while !stop.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(220) {
        let mut percent = u32::MAX;
        unsafe { EnumWindows(caption, std::ptr::addr_of_mut!(percent) as isize); }
        if percent <= 100 && samples.last().map(|&(_, p)| p) != Some(percent) {
            samples.push((start.elapsed().as_millis(), percent));
        }
        thread::sleep(Duration::from_millis(40));
    }
    samples
}

#[repr(C)]
struct UnknownTable {
    query: unsafe extern "system" fn(Ptr, &GUID, *mut Ptr) -> Hr,
    add_ref: unsafe extern "system" fn(Ptr) -> u32,
    release: unsafe extern "system" fn(Ptr) -> u32,
}
#[repr(C)]
struct OperationTable {
    unknown: UnknownTable,
    advise: unsafe extern "system" fn(Ptr, Ptr, *mut u32) -> Hr,
    unadvise: unsafe extern "system" fn(Ptr, u32) -> Hr,
    flags: unsafe extern "system" fn(Ptr, u32) -> Hr,
    // SetProgressMessage through MoveItems.
    unused: [usize; 10],
    copy_item: unsafe extern "system" fn(Ptr, Ptr, Ptr, Wide, Ptr) -> Hr,
    // CopyItems, DeleteItem, DeleteItems, NewItem.
    unused2: [usize; 4],
    perform: unsafe extern "system" fn(Ptr) -> Hr,
    aborted: unsafe extern "system" fn(Ptr, *mut i32) -> Hr,
}
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) { unsafe { CoUninitialize() } }
}
struct Com(Ptr);
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { ((**self.0.cast::<*const UnknownTable>()).release)(self.0); }
    }
}

type Start = unsafe extern "system" fn(Ptr) -> Hr;
type Pre = unsafe extern "system" fn(Ptr, u32, Ptr, Wide) -> Hr;
type PreTransfer = unsafe extern "system" fn(Ptr, u32, Ptr, Ptr, Wide) -> Hr;
type PostTransfer = unsafe extern "system" fn(Ptr, u32, Ptr, Ptr, Wide, Hr, Ptr) -> Hr;
#[repr(C)]
struct SinkTable {
    unknown: UnknownTable,
    start: Start,
    finish: unsafe extern "system" fn(Ptr, Hr) -> Hr,
    pre_rename: Pre,
    post_rename: unsafe extern "system" fn(Ptr, u32, Ptr, Wide, Hr, Ptr) -> Hr,
    pre_move: PreTransfer,
    post_move: PostTransfer,
    pre_copy: PreTransfer,
    post_copy: PostTransfer,
    pre_delete: unsafe extern "system" fn(Ptr, u32, Ptr) -> Hr,
    post_delete: unsafe extern "system" fn(Ptr, u32, Ptr, Hr, Ptr) -> Hr,
    pre_new: Pre,
    post_new: unsafe extern "system" fn(Ptr, u32, Ptr, Wide, Wide, u32, Hr, Ptr) -> Hr,
    update: unsafe extern "system" fn(Ptr, u32, u32) -> Hr,
    timers: [Start; 3],
}
#[repr(C)]
struct Sink {
    table: &'static SinkTable,
    refs: AtomicU32,
    start: Instant,
    samples: Mutex<Vec<(u128, u32, u32)>>,
}
unsafe extern "system" fn query(this: Ptr, id: &GUID, out: *mut Ptr) -> Hr {
    let matches = |i: GUID| (id.data1, id.data2, id.data3, id.data4) == (i.data1, i.data2, i.data3, i.data4);
    if !matches(UNKNOWN) && !matches(PROGRESS) {
        *out = null_mut();
        return 0x80004002u32 as Hr;
    }
    add_ref(this);
    *out = this;
    0
}
unsafe extern "system" fn add_ref(this: Ptr) -> u32 {
    (*this.cast::<Sink>()).refs.fetch_add(1, Ordering::Relaxed) + 1
}
unsafe extern "system" fn release(this: Ptr) -> u32 {
    let left = (*this.cast::<Sink>()).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 { drop(Box::from_raw(this.cast::<Sink>())); }
    left
}
unsafe extern "system" fn update(this: Ptr, total: u32, done: u32) -> Hr {
    let sink = &*this.cast::<Sink>();
    let elapsed = sink.start.elapsed();
    if let Ok(mut samples) = sink.samples.lock() {
        if samples.len() < 4096 { samples.push((elapsed.as_millis(), done, total)); }
    }
    if elapsed >= Duration::from_secs(110) { return 0x80004004u32 as Hr; }
    0
}
unsafe extern "system" fn noop(_: Ptr) -> Hr { 0 }
unsafe extern "system" fn finish(_: Ptr, _: Hr) -> Hr { 0 }
unsafe extern "system" fn pre(_: Ptr, _: u32, _: Ptr, _: Wide) -> Hr { 0 }
unsafe extern "system" fn renamed(_: Ptr, _: u32, _: Ptr, _: Wide, _: Hr, _: Ptr) -> Hr { 0 }
unsafe extern "system" fn transfer(_: Ptr, _: u32, _: Ptr, _: Ptr, _: Wide) -> Hr { 0 }
unsafe extern "system" fn transferred(_: Ptr, _: u32, _: Ptr, _: Ptr, _: Wide, _: Hr, _: Ptr) -> Hr { 0 }
unsafe extern "system" fn deleting(_: Ptr, _: u32, _: Ptr) -> Hr { 0 }
unsafe extern "system" fn deleted(_: Ptr, _: u32, _: Ptr, _: Hr, _: Ptr) -> Hr { 0 }
unsafe extern "system" fn created(_: Ptr, _: u32, _: Ptr, _: Wide, _: Wide, _: u32, _: Hr, _: Ptr) -> Hr { 0 }
static TABLE: SinkTable = SinkTable {
    unknown: UnknownTable { query, add_ref, release },
    start: noop, finish, pre_rename: pre, post_rename: renamed,
    pre_move: transfer, post_move: transferred, pre_copy: transfer, post_copy: transferred,
    pre_delete: deleting, post_delete: deleted, pre_new: pre, post_new: created,
    update, timers: [noop; 3],
};

fn check(hr: Hr, name: &str) -> Result<()> {
    ensure!(hr >= 0, "{name} HRESULT={hr:#010x}");
    Ok(())
}
fn item(path: &Path) -> Result<Com> {
    // The Shell parser expects local DOS paths, not canonical verbatim names.
    let wide: Vec<_> = path.as_os_str().encode_wide().collect();
    let dos = wide.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&wide);
    ensure!(dos.len() < 240 && dos.get(1..3) == Some(&[58, 92][..]) && !dos.contains(&0));
    let path = [dos, &[0]].concat();
    let mut result = null_mut();
    check(unsafe { SHCreateItemFromParsingName(path.as_ptr(), null_mut(), &SHELL_ITEM, &mut result) }, "Shell item")?;
    ensure!(!result.is_null());
    Ok(Com(result))
}
pub(super) fn copy(source: &Path, destination: &Path, bytes: &[u8]) -> Result<()> {
    let folder = destination.parent().context("missing isolated destination")?;
    ensure!(source.file_name() == destination.file_name() && fs::read_dir(folder)?.next().is_none());
    unsafe {
        check(CoInitializeEx(null_mut(), 2), "Shell STA")?;
        let _apartment = Apartment;
        let from = item(source)?;
        let to = item(folder)?;
        let mut op = null_mut();
        check(CoCreateInstance(&FILE_OPERATION, null_mut(), 1, &OPERATION_INTERFACE, &mut op), "IFileOperation")?;
        ensure!(!op.is_null());
        let _operation = Com(op);
        let vt = &**op.cast::<*const OperationTable>();
        // FOF_RENAMEONCOLLISION | FOF_NOERRORUI | FOFX_EARLYFAILURE. No silent flag.
        check((vt.flags)(op, 0x8 | 0x400 | 0x100000), "SetOperationFlags")?;
        let start = Instant::now();
        eprintln!("WPS_SHELL_COPY_START tick={}", GetTickCount64());
        let sink = Com(Box::into_raw(Box::new(Sink {
            table: &TABLE, refs: AtomicU32::new(1), start, samples: Mutex::new(Vec::new()),
        })).cast());
        let mut cookie = 0;
        check((vt.advise)(op, sink.0, &mut cookie), "Advise")?;
        let queued = (vt.copy_item)(op, from.0, to.0, null(), null_mut());
        let stop = AtomicBool::new(false);
        let (hr, titles) = thread::scope(|scope| {
            let observer = scope.spawn(|| watch_dialog(start, &stop));
            let hr = if queued >= 0 { (vt.perform)(op) } else { queued };
            stop.store(true, Ordering::Release);
            (hr, observer.join().expect("dialog observer"))
        });
        let unadvised = (vt.unadvise)(op, cookie);
        let samples = (*sink.0.cast::<Sink>()).samples.lock().map_err(|_| anyhow::anyhow!("Shell sink poisoned"))?;
        eprintln!("WPS_SHELL_VISIBLE_TITLE elapsed_ms,percent {titles:?}");
        eprintln!("WPS_SHELL_SINK elapsed_ms,completed_work,total_work {samples:?}");
        check(hr, "Shell copy")?;
        check(unadvised, "Unadvise")?;
        let mut aborted = 0;
        check((vt.aborted)(op, &mut aborted), "GetAnyOperationsAborted")?;
        ensure!(aborted == 0 && equal_file(destination, bytes)?, "Shell copy aborted or ZIP differs");
        let visible_values: std::collections::BTreeSet<_> = titles.iter().map(|&(_, p)| p)
            .filter(|p| (1..100).contains(p)).collect();
        let visible = visible_values.len() >= 2;
        let intermediate = samples.iter().any(|&(_, done, total)| done > 0 && done < total);
        eprintln!("WPS_SHELL_INTERMEDIATE visible_title={visible} sink={intermediate} distinct_visible={}", visible_values.len());
        // The sink alone does not establish that the user-visible copy UI
        // left 0%; a real caption in 1..99 is required for this opt-in test.
        ensure!(visible, "real Shell title lacks two distinct intermediate percentages (visible={visible_values:?}, sink intermediate={intermediate})");
    }
    Ok(())
}
