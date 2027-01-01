//! Test-only proposed V2/V3 registration wire and shape discriminator.
//! No WinRT/CFAPI or registry, migration, publisher or real owner grant.
//! Existing native joint_registration.h stays strictly V2. Shape alone
//! cannot establish a committed layout or authorize SetAsync.
type Guid = [u8; 16];
type Definition = (u8, &'static str);
type Resource = (u8, u16);
const PROVIDER: Guid = [0xfa,0x9a,0xfd,0x47,0x2a,0x24,0x37,0x44,0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c];
const V2_MAGIC: [u8; 20] = *b"CloudSync.Joint.v2\0\0";
const V3_MAGIC: [u8; 20] = *b"CloudSync.Joint.v3\0\0";
const V2_DEFS: [Definition;6] = [
 (1,"CloudSync selection scope / 同步范围"),
 (2,"CloudSync sync status / 同步状态"),
 (3,"CloudSync encryption policy / 加密策略"),
 (4,"CloudSync compression policy / 压缩策略"),
 (5,"CloudSync packing policy / 打包策略"),
 (6,"CloudSync preview policy / 预览策略"),
];
const V3_DEFS: [Definition;7] = [V2_DEFS[0],V2_DEFS[1],V2_DEFS[2],V2_DEFS[3],V2_DEFS[4],V2_DEFS[5],
 (7,"CloudSync large-file splitting / 大文件分片")];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Version { V2,V3 }
impl Version {
 fn magic(self)->[u8;20] { match self {Self::V2=>V2_MAGIC,Self::V3=>V3_MAGIC} }
 fn definitions(self)->&'static [Definition] { match self {Self::V2=>&V2_DEFS,Self::V3=>&V3_DEFS} }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct PhysicalRoot {volume:u32,high:u32,low:u32}
#[derive(Clone,Copy)]
struct View<'a> {id:&'a str,path:&'a str,provider:Guid,context:&'a [u8],definitions:&'a [Definition]}
#[derive(Clone,Copy)]
enum RegistryProvider { Missing,Observed(Guid),Unknown }
struct RootObservation<'a> {
 id:&'a str,path:&'a str,physical:PhysicalRoot,cf_root_file_id:u64,cf_context:&'a [u8],
 // Synthetic exact current observations only; real owner proof is mandatory.
 registry_root_matches:bool,registry_provider:RegistryProvider,by_id:View<'a>,by_folder:View<'a>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct QualifiedShape {version:Version,generation:Guid,physical:PhysicalRoot}
/// Exact discriminant and cross-view agreement only. Real registration result,
/// retained root owner/lease and native admission remain independent prerequisites.
fn registration_shape(expected:Version,o:&RootObservation<'_>)->Option<QualifiedShape>{
 if o.id.is_empty()||o.path.is_empty()||!o.registry_root_matches{return None}
 if !matches!(o.registry_provider,RegistryProvider::Missing)
    && !matches!(o.registry_provider,RegistryProvider::Observed(id) if id==PROVIDER){return None}
 let a=o.by_id;let b=o.by_folder;
 if [a,b].into_iter().any(|v|v.id!=o.id||v.path!=o.path
    ||(v.provider!=PROVIDER&&v.provider!=[0;16])
    ||v.definitions!=expected.definitions()){return None}
 let bytes=a.context;
 if bytes.len()!=64||bytes!=b.context||bytes!=o.cf_context
    ||bytes[..20]!=expected.magic()||bytes[20..36]!=PROVIDER{return None}
 let generation:Guid=bytes[36..52].try_into().ok()?;
 if generation==[0;16]{return None}
 let physical=PhysicalRoot{
    volume:u32::from_le_bytes(bytes[52..56].try_into().ok()?),
    high:u32::from_le_bytes(bytes[56..60].try_into().ok()?),
    low:u32::from_le_bytes(bytes[60..64].try_into().ok()?),
 };
 let file_id=(u64::from(physical.high)<<32)|u64::from(physical.low);
 if physical!=o.physical||file_id==0||file_id!=o.cf_root_file_id{return None}
 Some(QualifiedShape{version:expected,generation,physical})
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum VectorShape { Reject,PrefixOnly,RequiresCommittedFileLayoutProof }
/// Shape is not permission to set or omit any property. ID7 requires separate
/// actual current-file committed layout, catalog/generation/FileId proof; an
/// unknown file layout cannot use prefix-only shape to clear a prior ID7.
fn vector_shape(version:Version,resources:&[Resource])->VectorShape{
 if resources.is_empty()||resources.len()>version.definitions().len()
    ||!matches!(resources.first(),Some((1,202|231))){return VectorShape::Reject}
 let mut previous=0;
 for &(id,icon) in resources{
   if id<=previous{return VectorShape::Reject}
   previous=id;
   let valid=match (id,icon){
      (1,202|231)|(2,232|233|239)|(3,241)|(4,242)|(5,243)|(6,244)=>true,
      (7,245)=>version==Version::V3,
      _=>false,
   };
   if !valid{return VectorShape::Reject}
 }
 if previous==7{VectorShape::RequiresCommittedFileLayoutProof}else{VectorShape::PrefixOnly}
}

// Prospective lifecycle negotiation only. A successful shape observation
// never establishes ownership, absence, registration or retirement authority.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Binary { V2Only,V2AndV3 }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum RootState {
    /// All three absence observations and actual ordinary root qualification
    /// must be obtained independently under the current physical root lease.
    Absent {cf:bool,registry:bool,winrt_by_both:bool,ordinary:bool},
    Established(QualifiedShape),
    UnknownOrMixed,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Request {
    Connect {desired:Version,v3_explicit:bool,committed_route_available:bool,resource_available:bool},
    ExplicitRetire,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum LifecycleShape {
    Hold,
    UnsupportedExistingVersion,
    ExistingReconnectOnly {version:Version,requested_change_unavailable:bool},
    FreshRequiresRegistrationAuthority(Version),
    RetireRequiresSeparateCurrentAuthority(Version),
}
fn lifecycle_shape(binary:Binary,state:RootState,request:Request)->LifecycleShape{
    let supports=|v|v==Version::V2||binary==Binary::V2AndV3;
    match (state,request){
        (RootState::Established(q),_) if !supports(q.version)=>LifecycleShape::UnsupportedExistingVersion,
        (RootState::Established(q),Request::Connect{desired,..})=>LifecycleShape::ExistingReconnectOnly{
            version:q.version,requested_change_unavailable:desired!=q.version},
        (RootState::Established(q),Request::ExplicitRetire)=>
            LifecycleShape::RetireRequiresSeparateCurrentAuthority(q.version),
        (RootState::Absent{cf:true,registry:true,winrt_by_both:true,ordinary:true},
            Request::Connect{desired:Version::V2,..})=>LifecycleShape::FreshRequiresRegistrationAuthority(Version::V2),
        (RootState::Absent{cf:true,registry:true,winrt_by_both:true,ordinary:true},
            Request::Connect{desired:Version::V3,v3_explicit:true,committed_route_available:true,resource_available:true})
            if binary==Binary::V2AndV3=>LifecycleShape::FreshRequiresRegistrationAuthority(Version::V3),
        _=>LifecycleShape::Hold,
    }
}
#[cfg(test)]
mod tests{
 use super::*;
 const PHYSICAL:PhysicalRoot=PhysicalRoot{volume:0x12345678,high:0x11111111,low:0x22222222};
 const GEN:Guid=[0x44;16];
 fn bytes(version:Version)->[u8;64]{
   let mut b=[0;64];b[..20].copy_from_slice(&version.magic());b[20..36].copy_from_slice(&PROVIDER);
   b[36..52].copy_from_slice(&GEN);b[52..56].copy_from_slice(&PHYSICAL.volume.to_le_bytes());
   b[56..60].copy_from_slice(&PHYSICAL.high.to_le_bytes());b[60..64].copy_from_slice(&PHYSICAL.low.to_le_bytes());b
 }
 fn observation<'a>(wire:&'a[u8],defs:&'a[Definition])->RootObservation<'a>{
   let view=View{id:"synthetic-root",path:"synthetic-folder",provider:PROVIDER,context:wire,definitions:defs};
   RootObservation{id:view.id,path:view.path,physical:PHYSICAL,cf_root_file_id:0x1111111122222222,
       cf_context:wire,registry_root_matches:true,registry_provider:RegistryProvider::Observed(PROVIDER),by_id:view,by_folder:view}
 }
 #[test]
 fn registration_version_wire_definitions_and_cross_view_are_exact(){
   let native=include_str!("../native/joint_registration.h");
   assert!(native.contains("CloudSync.Joint.v2")&&native.contains("sizeof(Identity)==64"));
   assert!(native.contains("0x47fd9afa,0x242a,0x4437,{0x91,0xf3,0x9a,0x5b,0x89,0x56,0x82,0x1c}"));
   assert_eq!(&V3_DEFS[..6],&V2_DEFS);
   let v2=bytes(Version::V2);let v3=bytes(Version::V3);
   for (version,wire,defs) in [(Version::V2,&v2[..],&V2_DEFS[..]),(Version::V3,&v3[..],&V3_DEFS[..])]{
      let mut o=observation(wire,defs);
      assert_eq!(registration_shape(version,&o),Some(QualifiedShape{version,generation:GEN,physical:PHYSICAL}));
      o.by_id.provider=[0;16];o.by_folder.provider=[0;16];o.registry_provider=RegistryProvider::Missing;
      assert!(registration_shape(version,&o).is_some());
      o.registry_root_matches=false;assert!(registration_shape(version,&o).is_none());
      o.registry_root_matches=true;o.registry_provider=RegistryProvider::Unknown;assert!(registration_shape(version,&o).is_none());
   }
   assert!(registration_shape(Version::V2,&observation(&v3,&V3_DEFS)).is_none());
   assert!(registration_shape(Version::V3,&observation(&v2,&V2_DEFS)).is_none());
   assert!(registration_shape(Version::V3,&observation(&v3,&V2_DEFS)).is_none());
   assert!(registration_shape(Version::V2,&observation(&v2,&V3_DEFS)).is_none());
   assert!(registration_shape(Version::V3,&observation(b"CloudSync.Native\0",&V3_DEFS)).is_none());
   let mut wrong=v3;wrong[19]=1;assert!(registration_shape(Version::V3,&observation(&wrong,&V3_DEFS)).is_none());
   let mut wrong=v3;wrong[36..52].fill(0);assert!(registration_shape(Version::V3,&observation(&wrong,&V3_DEFS)).is_none());
   let mut o=observation(&v3,&V3_DEFS);
   o.by_folder.context=&v2;assert!(registration_shape(Version::V3,&o).is_none());
   o.by_folder.context=&v3;o.by_folder.definitions=&V2_DEFS;assert!(registration_shape(Version::V3,&o).is_none());
   o.by_folder.definitions=&V3_DEFS;o.cf_context=&v2;assert!(registration_shape(Version::V3,&o).is_none());
   o.cf_context=&v3;o.cf_root_file_id^=1;assert!(registration_shape(Version::V3,&o).is_none());
   o.cf_root_file_id^=1;o.by_id.provider=[1;16];assert!(registration_shape(Version::V3,&o).is_none());
   o.by_id.provider=PROVIDER;o.registry_provider=RegistryProvider::Observed([2;16]);assert!(registration_shape(Version::V3,&o).is_none());
 }
 #[test]
 fn vector_shape_preserves_v2_and_never_grants_v3_split_from_shape(){
   let prefix=[(1,231),(2,232),(3,241),(4,242),(5,243),(6,244)];
   let full=[(1,231),(2,232),(3,241),(4,242),(5,243),(6,244),(7,245)];
   assert_eq!(vector_shape(Version::V2,&prefix),VectorShape::PrefixOnly);
   assert_eq!(vector_shape(Version::V3,&prefix),VectorShape::PrefixOnly);
   assert_eq!(vector_shape(Version::V2,&full),VectorShape::Reject);
   assert_eq!(vector_shape(Version::V3,&full),VectorShape::RequiresCommittedFileLayoutProof);
   assert_eq!(vector_shape(Version::V3,&[(1,202),(7,245)]),VectorShape::RequiresCommittedFileLayoutProof);
   for invalid in [&[][..],&[(7,245)][..],&[(3,241)][..],&[(1,232)][..],
      &[(1,202),(2,232),(2,233)][..],&[(1,202),(7,245),(6,244)][..],&[(1,202),(7,244)][..],&[(1,202),(8,245)][..]]{
      assert_eq!(vector_shape(Version::V3,invalid),VectorShape::Reject);
   }
 }
 #[test]
 fn lifecycle_never_migrates_existing_or_downgrades_unknown_root(){
   let v2=RootState::Established(QualifiedShape{version:Version::V2,generation:GEN,physical:PHYSICAL});
   let v3=RootState::Established(QualifiedShape{version:Version::V3,generation:[0x55;16],physical:PHYSICAL});
   let request=|desired|Request::Connect{desired,v3_explicit:true,committed_route_available:true,resource_available:true};
   assert_eq!(lifecycle_shape(Binary::V2AndV3,v2,request(Version::V3)),LifecycleShape::ExistingReconnectOnly{version:Version::V2,requested_change_unavailable:true});
   assert_eq!(lifecycle_shape(Binary::V2AndV3,v3,request(Version::V2)),LifecycleShape::ExistingReconnectOnly{version:Version::V3,requested_change_unavailable:true});
   assert_eq!(lifecycle_shape(Binary::V2AndV3,v2,request(Version::V2)),LifecycleShape::ExistingReconnectOnly{version:Version::V2,requested_change_unavailable:false});
   for req in [request(Version::V2),request(Version::V3),Request::ExplicitRetire]{
      assert_eq!(lifecycle_shape(Binary::V2Only,v3,req),LifecycleShape::UnsupportedExistingVersion);
      assert_eq!(lifecycle_shape(Binary::V2AndV3,RootState::UnknownOrMixed,req),LifecycleShape::Hold);
   }
   assert_eq!(lifecycle_shape(Binary::V2AndV3,v3,Request::ExplicitRetire),LifecycleShape::RetireRequiresSeparateCurrentAuthority(Version::V3));
   assert_eq!(lifecycle_shape(Binary::V2AndV3,v2,Request::ExplicitRetire),LifecycleShape::RetireRequiresSeparateCurrentAuthority(Version::V2));
   let absent=RootState::Absent{cf:true,registry:true,winrt_by_both:true,ordinary:true};
   assert_eq!(lifecycle_shape(Binary::V2AndV3,absent,request(Version::V3)),LifecycleShape::FreshRequiresRegistrationAuthority(Version::V3));
   assert_eq!(lifecycle_shape(Binary::V2Only,absent,request(Version::V3)),LifecycleShape::Hold);
   assert_eq!(lifecycle_shape(Binary::V2Only,absent,request(Version::V2)),LifecycleShape::FreshRequiresRegistrationAuthority(Version::V2));
   assert_eq!(lifecycle_shape(Binary::V2AndV3,absent,Request::ExplicitRetire),LifecycleShape::Hold);
   for i in 0..4{
      let incomplete=RootState::Absent{cf:i!=0,registry:i!=1,winrt_by_both:i!=2,ordinary:i!=3};
      assert_eq!(lifecycle_shape(Binary::V2AndV3,incomplete,request(Version::V3)),LifecycleShape::Hold);
      assert_eq!(lifecycle_shape(Binary::V2Only,incomplete,request(Version::V2)),LifecycleShape::Hold);
   }
   for i in 0..3{
      let not_ready=Request::Connect{desired:Version::V3,v3_explicit:i!=0,committed_route_available:i!=1,resource_available:i!=2};
      assert_eq!(lifecycle_shape(Binary::V2AndV3,absent,not_ready),LifecycleShape::Hold);
   }
 }
}
