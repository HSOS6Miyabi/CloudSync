//! Native directory presentation leases. Callers retain all root/target
//! verification, active byte accounting and hydration scheduling.
use std::{ffi::c_void,path::Path};
unsafe extern "C" {
    fn cs_begin_directory_read(path:*const u16,stamp:*mut i64)->*mut c_void;
    fn cs_begin_directory_transfer(path:*const u16,stamp:*mut i64,volume:u64,file_id:u64,root_id:u64)->*mut c_void;
    fn cs_end_directory_read(token:*mut c_void,stamp:i64);
}
/// Callback-local hydration lease. The raw pointer retains its original
/// non-Send ownership, and the same native release runs exactly once.
#[doc(hidden)]
pub struct NativeDirectoryRead(*mut c_void,i64);
impl NativeDirectoryRead{
    #[inline]
    pub fn begin(path:&Path)->Option<Self>{
        let mut stamp=0;
        let h=unsafe{cs_begin_directory_read(crate::cloud_native::wide(path).as_ptr(),&mut stamp)};
        (!h.is_null()).then(||Self(h,stamp))
    }
}
impl Drop for NativeDirectoryRead{
    #[inline]
    fn drop(&mut self){unsafe{cs_end_directory_read(self.0,self.1)}}
}
/// Existing transfer planner's token is deliberately exposed-provenance
/// usize (not a new raw pointer or ownership). The planner owns its lease,
/// never an SDK-retained progress callback.
pub(crate) struct NativeDirectoryTransfer{token:usize,stamp:i64}
impl NativeDirectoryTransfer{
    #[inline]
    pub(crate) fn begin(path:&Path,volume:u64,file_id:u64,root_id:u64)->Option<Self>{
        let wide=crate::cloud_native::wide(path);
        let mut stamp=0;
        let token=unsafe{cs_begin_directory_transfer(wide.as_ptr(),&mut stamp,volume,file_id,root_id)};
        (!token.is_null()).then(||Self{token:token.expose_provenance(),stamp})
    }
}
impl Drop for NativeDirectoryTransfer{
    #[inline]
    fn drop(&mut self){unsafe{cs_end_directory_read(std::ptr::with_exposed_provenance_mut(self.token),self.stamp)}}
}
