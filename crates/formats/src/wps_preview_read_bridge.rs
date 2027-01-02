//! Internal WPS managed preview read seam. A verified owner must provide a
//! current dedicated namespace, exact authenticated manifest and per-record
//! range grant. No config/env/session discovery, no original content reader,
//! no provider write or production mounting. The existing local/native WPS
//! thumbnail behavior is unchanged: explicitly attached managed cold preview
//! is unavailable on failure, never silently falls back to vendor thumbnails,
//! original hydration or an unqualified local cache.
use super::*;
use std::cell::{Cell,RefCell};
use wps365_sdk::client::{ApprovedRawStorageV2,ExpectedRawObjectV2,FreshCodecReadOnlyOwnerV2,StrictRawRangeGrantV2};

#[derive(Clone,PartialEq,Eq)]
#[doc(hidden)] pub struct VerifiedWpsPreviewGrant {
    #[doc(hidden)] pub namespace_identity:String,
    #[doc(hidden)] pub group:i64,
    #[doc(hidden)] pub parent:i64,
    #[doc(hidden)] pub view:RemotePreviewReadView,
    #[doc(hidden)] pub manifest:ExpectedRawObjectV2,
    #[doc(hidden)] pub pack:ExpectedRawObjectV2,
    // Full immutable object digest from the prior owner/publisher receipt,
    // not inferred from a cold range or provider SHA-1 alone.
    #[doc(hidden)] pub manifest_full_blake3:String,
    #[doc(hidden)] pub pack_full_blake3:String,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[doc(hidden)] pub enum WpsPreviewObject{SealedManifest,ExactPackRange}
impl VerifiedWpsPreviewGrant {
    fn exact_raw_grant(&self,object:WpsPreviewObject)->Result<StrictRawRangeGrantV2>{
        match object{
            WpsPreviewObject::SealedManifest=>StrictRawRangeGrantV2::new(self.manifest.clone(),0,
                usize::try_from(self.view.manifest_len)?,&self.view.manifest_digest),
            WpsPreviewObject::ExactPackRange=>StrictRawRangeGrantV2::new(self.pack.clone(),self.view.offset,
                usize::try_from(self.view.range_len)?,&self.view.range_digest),
        }
    }
    fn valid(&self)->bool{
        // First version has no subrange digest list. Never split a large
        // authenticated range into guessed pieces or fetch a whole pack as
        // fallback for a missing range. Manifest itself requires exact206.
        opaque(&self.namespace_identity)&&self.view.valid()&&self.group>0&&self.parent>0
            &&self.manifest.group==self.group&&self.pack.group==self.group
            &&self.manifest.parent==self.parent&&self.pack.parent==self.parent
            &&self.manifest.userid==self.pack.userid&&self.manifest.companyid==self.pack.companyid
            &&self.manifest.is_company_account==self.pack.is_company_account
            &&self.manifest.file!=self.pack.file&&!self.manifest.name.eq_ignore_ascii_case(&self.pack.name)
            &&self.manifest.stored_bytes==self.view.manifest_len&&self.pack.stored_bytes==self.view.pack.len
            &&self.manifest_full_blake3==self.view.manifest_digest&&self.pack_full_blake3==self.view.pack.id
            &&self.exact_raw_grant(WpsPreviewObject::SealedManifest).is_ok()
            &&self.exact_raw_grant(WpsPreviewObject::ExactPackRange).is_ok()
    }
}

/// External actual owner still needs to prove the dedicated CS-only
/// namespace/account/catalog/key/worker grant. No synthetic grant can be
/// inferred from a WPS cookie, file ID or ordinary workspace baseline.
pub(crate) trait WpsPreviewGrantAuthority {
    fn current_wps_preview_grant(&self)->Result<Option<VerifiedWpsPreviewGrant>>{Ok(None)}
    fn approved_storage(&self,_grant:&VerifiedWpsPreviewGrant,_object:WpsPreviewObject)->Result<&ApprovedRawStorageV2>{
        anyhow::bail!("WPS managed preview storage authority unavailable")
    }
}
#[doc(hidden)] pub trait AuthenticatedWpsPreviewRead {
    fn current_wps_preview_grant(&self)->Result<Option<VerifiedWpsPreviewGrant>>{Ok(None)}
    fn read_exact(&self,_grant:&VerifiedWpsPreviewGrant,_object:WpsPreviewObject)->Result<Vec<u8>>{
        anyhow::bail!("WPS managed preview read owner unavailable")
    }
}
/// Direct additive SDK adapter: consumes a previously qualified read-only
/// saved-session owner and explicit managed grant authority. No construction
/// of that owner here; actual caller/mount remains unavailable.
pub(crate) struct SavedSessionWpsPreviewProvider<'a,A:WpsPreviewGrantAuthority>{
    authority:&'a A,client:&'a FreshCodecReadOnlyOwnerV2,
}
impl<'a,A:WpsPreviewGrantAuthority> SavedSessionWpsPreviewProvider<'a,A>{
    pub(crate) fn new(authority:&'a A,client:&'a FreshCodecReadOnlyOwnerV2)->Self{Self{authority,client}}
}
impl<A:WpsPreviewGrantAuthority> AuthenticatedWpsPreviewRead for SavedSessionWpsPreviewProvider<'_,A>{
    fn current_wps_preview_grant(&self)->Result<Option<VerifiedWpsPreviewGrant>>{self.authority.current_wps_preview_grant()}
    fn read_exact(&self,grant:&VerifiedWpsPreviewGrant,object:WpsPreviewObject)->Result<Vec<u8>>{
        ensure!(grant.valid()&&self.authority.current_wps_preview_grant()?.as_ref()==Some(grant),
            "WPS managed preview grant no longer current");
        let approval=self.authority.approved_storage(grant,object)?;
        let exact=grant.exact_raw_grant(object)?;
        ensure!(self.authority.current_wps_preview_grant()?.as_ref()==Some(grant),"WPS preview owner changed before raw read");
        let bytes=self.client.read_strict_raw_range_v2(&exact,approval)
            .map_err(|_|anyhow::anyhow!("WPS managed preview cloud read unavailable"))?;
        ensure!(self.authority.current_wps_preview_grant()?.as_ref()==Some(grant),"WPS preview owner changed after raw read");
        Ok(bytes)
    }
}

/// In-flight cache is encrypted verified bytes ONLY, under exactly one
/// observed view and revocable owner. Never persistent, never reused by
/// another view/owner. Cached bytes require an independent current grant
/// check on every access; cloud failure/revocation retires the bridge and
/// clears the cache. No automatic retry or alternate source.
pub(crate) struct WpsManagedPreviewReadBridge<'a,P:AuthenticatedWpsPreviewRead>{
    provider:&'a P,grant:VerifiedWpsPreviewGrant,authority:ObservedPreviewAuthority,
    manifest:RefCell<Option<Vec<u8>>>,range:RefCell<Option<Vec<u8>>>,
    attempted_manifest:Cell<bool>,attempted_range:Cell<bool>,
}
impl<'a,P:AuthenticatedWpsPreviewRead> WpsManagedPreviewReadBridge<'a,P>{
    pub(crate) fn open(provider:&'a P)->Result<Self>{
        let grant=provider.current_wps_preview_grant().map_err(|_|anyhow::anyhow!("WPS managed preview owner unavailable"))?
            .context("WPS managed preview grant absent")?;
        ensure!(grant.valid(),"WPS managed preview grant invalid");
        let this=Self{provider,grant,authority:ObservedPreviewAuthority::default(),
            manifest:RefCell::new(None),range:RefCell::new(None),attempted_manifest:Cell::new(false),attempted_range:Cell::new(false)};
        this.check()?;Ok(this)
    }
    fn retire(&self){
        let _=self.authority.check(||false);
        self.manifest.borrow_mut().take();self.range.borrow_mut().take();
    }
    fn check(&self)->Result<()>{
        if !self.authority.check(||self.provider.current_wps_preview_grant().is_ok_and(|v|v.as_ref()==Some(&self.grant))){
            self.retire();anyhow::bail!("WPS managed preview cloud unavailable; owner retired")
        }
        Ok(())
    }
    fn receive(&self,view:&RemotePreviewReadView,object:WpsPreviewObject)->Result<Vec<u8>>{
        self.check()?;
        ensure!(view==&self.grant.view,"WPS managed preview view differs");
        let (cache,attempted,len,digest)=match object{
            WpsPreviewObject::SealedManifest=>(&self.manifest,&self.attempted_manifest,view.manifest_len,&view.manifest_digest),
            WpsPreviewObject::ExactPackRange=>(&self.range,&self.attempted_range,view.range_len,&view.range_digest),
        };
        let cached=cache.borrow().clone();
        if let Some(bytes)=cached{self.check()?;return Ok(bytes)}
        if attempted.replace(true){self.retire();anyhow::bail!("WPS managed preview cloud unavailable; no retry")}
        let result=self.provider.read_exact(&self.grant,object);
        let bytes=match result{Ok(bytes)=>bytes,Err(_)=>{self.retire();anyhow::bail!("WPS managed preview cloud unavailable")}};
        if bytes.len() as u64!=len||hash(&bytes)!=*digest{
            self.retire();anyhow::bail!("WPS managed preview exact readback differs")
        }
        self.check()?;*cache.borrow_mut()=Some(bytes.clone());self.check()?;Ok(bytes)
    }
    /// Connect the existing authenticated encrypted preview manifest/record
    /// reader to the one precise WPS remote view. A future explicit managed
    /// HTTP owner may call this; no ordinary WPS media branch changes.
    pub(crate) fn read_selected(&self,codec:&impl RecordCodec)->Result<Vec<u8>>{
        let result=(||->Result<Vec<u8>>{
            let store=RemotePreviewReadStore::open(self)?;
            let view=&self.grant.view;
            let bytes=read_committed_record(&store,&view.binding_id,view.generation,&view.logical_id,Domain::Preview,codec)?;
            self.check()?;Ok(bytes)
        })();
        if result.is_err(){self.retire()} result
    }
}
impl<P:AuthenticatedWpsPreviewRead> RemotePreviewReadTransport for WpsManagedPreviewReadBridge<'_,P>{
    fn current(&self)->Result<Option<RemotePreviewReadView>>{self.check()?;Ok(Some(self.grant.view.clone()))}
    fn sealed_manifest(&self,view:&RemotePreviewReadView)->Result<Vec<u8>>{self.receive(view,WpsPreviewObject::SealedManifest)}
    fn immutable_range(&self,view:&RemotePreviewReadView)->Result<Vec<u8>>{self.receive(view,WpsPreviewObject::ExactPackRange)}
}

// Explicit host-only route for one read of a current managed item. Ordinary
// WPS media and the existing managed-local CLI remain separate. Until a
// production issuer can establish the dedicated head from authenticated
// provider observations this entry is unavailable, never a local/vendor
// fallback. No operation is triggered merely by selecting a workspace.
#[doc(hidden)] pub fn read_explicit_wps_managed_preview(
    inspect:bool,
    provider:&impl AuthenticatedWpsPreviewRead,
    index:&impl crate::preview_pack::AuthorizedPreviewIndex,
    profile:&crate::desktop_preview::ProfileBinding,
    path:&str,
    codec:&impl RecordCodec,
)->std::result::Result<crate::desktop_preview::Preview,crate::desktop_preview::Failure>{
    use crate::{desktop_preview::{Failure,Source,MAX_PREVIEW_BYTES},preview_pack};
    if !inspect{return Err(Failure::Unauthorized)}
    // The request only carries an already selected profile/path. Capture
    // current independently authenticated index and worker state *before*
    // obtaining the separate provider's selected immutable view.
    let ticket=preview_pack::capture(index,profile,path).map_err(|_|Failure::Unauthorized)?;
    let reference=preview_pack::worker_reference(index,&ticket).map_err(|_|Failure::Unauthorized)?;
    let current=ticket.current_context();
    let bridge=WpsManagedPreviewReadBridge::open(provider).map_err(|_|Failure::Unavailable)?;
    let result=(||->Result<crate::desktop_preview::Preview>{
        let v=&bridge.grant.view;
        ensure!(v.binding_id==current.binding_id&&v.directory_id==current.directory_id
            &&v.logical_id==current.logical_id&&v.pack.class.parent_id==current.parent_id
            &&v.pack.class.policy_revision==current.policy_revision
            &&v.pack.class.key_version==Some(current.key_version),
            "WPS preview selection is not the granted current item");
        preview_pack::recheck_worker(index,&ticket,reference)?;
        let store=RemotePreviewReadStore::open(&bridge)?;
        // Unlike the low-level record reader, this existing product reader
        // checks the content/renderer version, exact path and placement,
        // authenticated image format, dimensions and current worker reference.
        let (preview,digest)=preview_pack::read_preview_with_manifest_receipt(
            &store,index,&ticket,v.generation,codec,reference)?;
        ensure!(blake3::Hash::from_bytes(digest).to_hex().to_string()==v.manifest_digest
            &&preview.source==Source::Cloud&&preview.bytes.len()<=MAX_PREVIEW_BYTES,
            "WPS preview output differs from exact current grant");
        preview_pack::recheck_worker(index,&ticket,reference)?;
        bridge.check()?;
        Ok(preview)
    })();
    if result.is_err(){bridge.retire()}
    result.map_err(|_|Failure::Unavailable)
}

#[cfg(test)]
mod tests{
    use super::*;
    use protocol_digest::{Digest,Sha1};
    struct Fake {
        current:RefCell<Option<VerifiedWpsPreviewGrant>>,sealed:Vec<u8>,record_range:Vec<u8>,
        manifests:Cell<usize>,ranges:Cell<usize>,fail_range:bool,corrupt_range:bool,
    }
    impl AuthenticatedWpsPreviewRead for Fake{
        fn current_wps_preview_grant(&self)->Result<Option<VerifiedWpsPreviewGrant>>{Ok(self.current.borrow().clone())}
        fn read_exact(&self,grant:&VerifiedWpsPreviewGrant,object:WpsPreviewObject)->Result<Vec<u8>>{
            ensure!(self.current.borrow().as_ref()==Some(grant),"synthetic grant changed");
            match object{
                WpsPreviewObject::SealedManifest=>{self.manifests.set(self.manifests.get()+1);Ok(self.sealed.clone())}
                WpsPreviewObject::ExactPackRange=>{
                    self.ranges.set(self.ranges.get()+1);
                    ensure!(!self.fail_range,"synthetic cloud unavailable");
                    let mut b=self.record_range.clone();if self.corrupt_range{b[0]^=1}Ok(b)
                }
            }
        }
    }
    fn expected(file:i64,name:&str,bytes:&[u8])->ExpectedRawObjectV2{
        ExpectedRawObjectV2{userid:9,companyid:0,is_company_account:false,group:7,parent:6,file,
            version:3,name:name.into(),stored_bytes:bytes.len() as u64,stored_sha1: ::hex::encode(Sha1::digest(bytes))}
    }
    #[test]
    fn wps_managed_preview_explicit_host_read_requires_current_item_and_real_image()->Result<()>{
        use crate::{desktop_preview::{Failure,ProfileBinding,Source,Version},preview_pack::{self,AuthorizedPreviewIndex,CurrentPreview}};
        struct Index(RefCell<Option<CurrentPreview>>);
        impl AuthorizedPreviewIndex for Index{
            fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{
                self.0.borrow().as_ref().filter(|c|&c.profile==p&&c.relative_path==path).cloned()
            }
        }
        let c=TestCodec::new(false)?;
        let d=tempfile::tempdir()?;let stage=d.path().join("stage");fs::create_dir(&stage)?;
        let base=Local::open(d.path().join("remote"))?;
        let profile=ProfileBinding{profile:"synthetic-managed-wps".into(),root_identity:"synthetic root".into()};
        let context=CurrentPreview{profile:profile.clone(),relative_path:"Folder/photo.png".into(),binding_id:hash(b"binding"),
            directory_id:hash(b"directory"),parent_id:hash(b"parent"),logical_id:hash(b"source logical"),
            content_version:hash(b"source version"),source:Version{modified:"1".into(),size:17,hash:hash(b"original different bytes")},
            policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
        let index=Index(RefCell::new(Some(context.clone())));
        let ticket=preview_pack::capture(&index,&profile,&context.relative_path)?;
        let mut png=std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(32,16,image::Rgba([60,90,120,255])))
            .write_to(&mut png,image::ImageFormat::Png)?;
        let png=png.into_inner();
        let encoded=prepare_scoped(context.logical_id.clone(),preview_pack::source_identity(&ticket)?,1,context.policy_revision,
            context.binding_id.clone(),context.directory_id.clone(),Placement{parent_id:context.parent_id.clone(),temperature:1},
            Domain::Preview,Format::Raw,true,Some(1),&png,&c)?;
        let(packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[encoded],GroupMode::Directory,&c)?;
        let empty=Manifest{generation:0,binding_id:context.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
        let m=append_generation(&base,&empty,&packs,entries,&c)?;
        let e=&m.entries[&format!("preview:{}",context.logical_id)];let sealed=base.read_manifest(1)?;let pack=m.packs[&e.pack_id].clone();
        let full=base.read_range(&pack,0,pack.len)?;let range=base.read_range(&pack,e.offset,e.stored_len)?;
        let grant=VerifiedWpsPreviewGrant{namespace_identity:hash(b"dedicated synthetic namespace"),group:7,parent:6,
            view:RemotePreviewReadView{owner_incarnation:hash(b"owner"),remote_epoch:hash(b"epoch"),binding_id:m.binding_id,
                directory_id:context.directory_id.clone(),logical_id:context.logical_id.clone(),generation:1,manifest_len:sealed.len() as u64,
                manifest_digest:hash(&sealed),pack,offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()},
            manifest:expected(20,"sealed-head",&sealed),pack:expected(21,"preview-pack",&full),
            manifest_full_blake3:hash(&sealed),pack_full_blake3:hash(&full)};
        let provider=Fake{current:RefCell::new(Some(grant.clone())),sealed,record_range:range,
            manifests:Cell::new(0),ranges:Cell::new(0),fail_range:false,corrupt_range:false};
        let run=|inspect,path:&str|read_explicit_wps_managed_preview(inspect,&provider,&index,&profile,path,&c);
        assert_eq!(run(false,&context.relative_path).unwrap_err(),Failure::Unauthorized);
        assert_eq!(run(true,"Folder/other.png").unwrap_err(),Failure::Unauthorized);
        let mut other=context.clone();other.logical_id=hash(b"other logical");*index.0.borrow_mut()=Some(other);
        assert_eq!(run(true,&context.relative_path).unwrap_err(),Failure::Unavailable);
        assert_eq!((provider.manifests.get(),provider.ranges.get()),(0,0));
        *index.0.borrow_mut()=Some(context.clone());
        let p=run(true,&context.relative_path).map_err(|e|anyhow::anyhow!("{e:?}"))?;
        assert_eq!(p.bytes,png);assert_eq!((p.width,p.height),(32,16));assert_eq!(p.mime,"image/png");
        assert_eq!(p.source,Source::Cloud);assert_eq!(p.version,context.source);
        assert_eq!((provider.manifests.get(),provider.ranges.get()),(1,1));
        // A stale content revision may not use the same encrypted record;
        // no range is read, and no original or vendor source is available.
        let mut stale=context.clone();stale.content_version=hash(b"changed source version");*index.0.borrow_mut()=Some(stale);
        assert_eq!(run(true,&context.relative_path).unwrap_err(),Failure::Unavailable);
        assert_eq!((provider.manifests.get(),provider.ranges.get()),(2,1));
        *index.0.borrow_mut()=Some(context.clone());provider.current.borrow_mut().take();
        assert_eq!(run(true,&context.relative_path).unwrap_err(),Failure::Unavailable);
        assert_eq!((provider.manifests.get(),provider.ranges.get()),(2,1));
        Ok(())
    }

    #[test]
    fn wps_managed_preview_bridge_exact_encrypted_range_cache_and_unavailable()->Result<()>{
        // Real encrypted local fixture pack/manifest with synthetic owner
        // and byte oracle; no SDK auth construction, provider or network.
        let d=tempfile::tempdir()?;let stage=d.path().join("stage");fs::create_dir(&stage)?;
        let base=Local::open(d.path().join("remote"))?;let c=TestCodec::new(true)?;
        let id=hash(b"wps preview synthetic record");
        let clear=b"synthetic WPS preview pixels";
        let p=prepare(id.clone(),hash(b"preview-only source identity"),1,1,Domain::Preview,Format::Raw,true,Some(1),clear,&c)?;
        let(packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[p],GroupMode::Directory,&c)?;
        let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
        let m=append_generation(&base,&empty,&packs,entries,&c)?;
        let e=&m.entries[&format!("preview:{id}")];let sealed=base.read_manifest(1)?;let pack=m.packs[&e.pack_id].clone();
        let full=base.read_range(&pack,0,pack.len)?;
        let range=base.read_range(&pack,e.offset,e.stored_len)?;
        let view=RemotePreviewReadView{owner_incarnation:hash(b"owner"),remote_epoch:hash(b"epoch"),binding_id:m.binding_id.clone(),
            directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:1,manifest_len:sealed.len() as u64,
            manifest_digest:hash(&sealed),pack,offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
        let grant=VerifiedWpsPreviewGrant{namespace_identity:hash(b"dedicated WPS preview"),group:7,parent:6,view,
            manifest:expected(20,"sealed-head", &sealed),pack:expected(21,"encrypted-preview-pack",&full),
            manifest_full_blake3:hash(&sealed),pack_full_blake3:hash(&full)};
        let fake=|g:VerifiedWpsPreviewGrant,fail_range:bool,corrupt_range:bool|Fake{current:RefCell::new(Some(g)),
            sealed:sealed.clone(),record_range:range.clone(),manifests:Cell::new(0),ranges:Cell::new(0),fail_range,corrupt_range};
        let ok=fake(grant.clone(),false,false);
        let bridge=WpsManagedPreviewReadBridge::open(&ok)?;
        assert_eq!(bridge.read_selected(&c)?,clear);
        assert_eq!((ok.manifests.get(),ok.ranges.get()),(1,1));
        assert_eq!(bridge.read_selected(&c)?,clear); // same exact observed view cache only
        assert_eq!((ok.manifests.get(),ok.ranges.get()),(1,1));
        let read=RemotePreviewReadStore::open(&bridge)?;
        assert!(read.publish_manifest(1,&sealed).is_err());
        assert!(read.create_immutable(&grant.view.pack,d.path()).is_err());
        ok.current.borrow_mut().take();
        assert!(bridge.read_selected(&c).is_err()); // cached bytes still denied on revoked authority
        assert!(bridge.manifest.borrow().is_none()&&bridge.range.borrow().is_none());
        *ok.current.borrow_mut()=Some(grant.clone());
        assert!(bridge.read_selected(&c).is_err()); // sticky retirement, no cache/vendor fallback
        assert_eq!((ok.manifests.get(),ok.ranges.get()),(1,1));

        let mut wrong=grant.clone();wrong.pack.parent=9;
        let denied=fake(wrong,false,false);assert!(WpsManagedPreviewReadBridge::open(&denied).is_err());
        assert_eq!((denied.manifests.get(),denied.ranges.get()),(0,0));
        let mut wrong_digest=grant.clone();wrong_digest.pack_full_blake3=hash(b"unrelated object");
        let denied=fake(wrong_digest,false,false);assert!(WpsManagedPreviewReadBridge::open(&denied).is_err());
        assert_eq!((denied.manifests.get(),denied.ranges.get()),(0,0));
        let unavailable=fake(grant.clone(),true,false);
        let bridge=WpsManagedPreviewReadBridge::open(&unavailable)?;
        assert!(bridge.read_selected(&c).is_err());
        assert!(bridge.read_selected(&c).is_err());
        assert_eq!((unavailable.manifests.get(),unavailable.ranges.get()),(1,1));
        assert!(bridge.manifest.borrow().is_none()&&bridge.range.borrow().is_none());
        let corrupted=fake(grant,false,true);
        let bridge=WpsManagedPreviewReadBridge::open(&corrupted)?;
        assert!(bridge.read_selected(&c).is_err());
        assert_eq!((corrupted.manifests.get(),corrupted.ranges.get()),(1,1));
        Ok(())
    }
}
