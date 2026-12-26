// Source-only future SDK proof helpers. No HTTP/cache/credentials/public
// generic connection_test change. A host must separately authenticate and
// bind the account, approved non-root parent and durable one-attempt arm.
use anyhow::{Context,Result,ensure};
use serde::de::{self,Deserialize,Deserializer,MapAccess,SeqAccess,Visitor};
use serde_json::{Map,Number,Value};
use std::fmt;

struct UniqueJson(Value);
impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value=UniqueJson;
            fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("unique bounded JSON")}
            fn visit_bool<E:de::Error>(self,v:bool)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::Bool(v)))}
            fn visit_i64<E:de::Error>(self,v:i64)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::Number(v.into())))}
            fn visit_u64<E:de::Error>(self,v:u64)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::Number(v.into())))}
            fn visit_f64<E:de::Error>(self,v:f64)->std::result::Result<Self::Value,E>{
                Number::from_f64(v).map(|n|UniqueJson(Value::Number(n))).ok_or_else(||E::custom("invalid JSON number"))
            }
            fn visit_str<E:de::Error>(self,v:&str)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::String(v.to_owned())))}
            fn visit_string<E:de::Error>(self,v:String)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::String(v)))}
            fn visit_unit<E:de::Error>(self)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::Null))}
            fn visit_none<E:de::Error>(self)->std::result::Result<Self::Value,E>{Ok(UniqueJson(Value::Null))}
            fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->std::result::Result<Self::Value,A::Error>{
                let mut values=Vec::new();while let Some(v)=a.next_element::<UniqueJson>()?{values.push(v.0);}
                Ok(UniqueJson(Value::Array(values)))
            }
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->std::result::Result<Self::Value,A::Error>{
                let mut map=Map::new();while let Some(key)=a.next_key::<String>()?{
                    if map.contains_key(&key){return Err(de::Error::custom("duplicate JSON key"));}
                    map.insert(key,a.next_value::<UniqueJson>()?.0);
                }
                Ok(UniqueJson(Value::Object(map)))
            }
        }
        d.deserialize_any(V)
    }
}
fn raw_json(raw:&[u8])->Result<Value>{
    ensure!(!raw.is_empty()&&raw.len()<=1024*1024,"strict WPS observation size unverified");
    let mut decoder=serde_json::Deserializer::from_slice(raw);
    let UniqueJson(value)=UniqueJson::deserialize(&mut decoder).map_err(|_|anyhow::anyhow!("strict WPS observation JSON unverified"))?;
    decoder.end().map_err(|_|anyhow::anyhow!("strict WPS observation JSON unverified"))?;
    Ok(value)
}
fn decimal_text(s:&str)->Option<i64>{
    if s.is_empty()||s.len()>19||!s.bytes().all(|b|b.is_ascii_digit())||(s.len()>1&&s.starts_with('0')){return None}
    s.parse().ok()
}
fn decimal(v:&Value)->Option<i64>{v.as_i64().filter(|n|*n>=0).or_else(||v.as_str().and_then(decimal_text))}
fn num(v:&Value,key:&str)->Result<i64>{v.get(key).and_then(decimal).context("strict WPS identity missing")}
fn id(v:&Value)->Result<i64>{
    let a=v.get("id");let b=v.get("fileid");
    ensure!(a.is_some()!=b.is_some(),"strict WPS identity ambiguous");
    a.or(b).and_then(decimal).filter(|n|*n>0).context("strict WPS ID missing")
}
fn ok(v:&Value)->Result<()>{ensure!(v.is_object()&&v.get("result").and_then(Value::as_str)==Some("ok"),"strict WPS result unverified");Ok(())}
fn body(v:&Value)->Result<&Value>{
    ok(v)?;
    ensure!(v.get("data").is_none(),"strict WPS wrapper unqualified");
    if let Some(f)=v.get("fileinfo"){
        ensure!(f.is_object()&&["id","fileid","groupid","parentid","fname","ftype","deleted"].iter().all(|k|v.get(*k).is_none()),"strict WPS wrapper ambiguous");
        Ok(f)
    }else{Ok(v)}
}
pub(crate) fn strict_selected_test_folder(scope:Option<&str>,folders:Option<&str>)->Result<(i64,i64)>{
    ensure!(scope==Some("folders"),"strict WPS test requires exactly one positive selected folder");
    let s=folders.context("strict WPS test folder missing")?;
    let (g,f)=s.split_once(':').context("strict WPS test folder invalid")?;
    let g=decimal_text(g).filter(|n|*n>0).context("strict WPS group invalid")?;
    let f=decimal_text(f).filter(|n|*n>0).context("strict WPS folder invalid")?;
    ensure!(s==format!("{g}:{f}"),"strict WPS folder not canonical");
    Ok((g,f))
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ExpectedTrialFolder {pub group:i64,pub parent:i64,pub id:i64,pub name:String}
fn exact_folder(v:&Value,expected:&ExpectedTrialFolder)->Result<()>{
    ensure!(expected.group>0&&expected.parent>=0&&expected.id>0&&expected.parent!=expected.id&&!expected.name.is_empty(),"strict WPS expected folder invalid");
    ensure!(id(v)?==expected.id&&num(v,"groupid")?==expected.group&&num(v,"parentid")?==expected.parent&&
        v.get("fname").and_then(Value::as_str)==Some(expected.name.as_str())&&
        v.get("ftype").and_then(Value::as_str)==Some("folder")&&v.get("deleted").and_then(Value::as_bool)==Some(false),
        "strict WPS folder identity differs");
    Ok(())
}
fn terminal_single_page(v:&Value)->Result<&[Value]>{
    ok(v)?;
    ensure!(v.get("next_offset").and_then(Value::as_i64)==Some(-1)
        ||v.get("next_offset").and_then(Value::as_str)==Some("-1"),"strict WPS listing not terminal");
    Ok(v.get("files").and_then(Value::as_array).context("strict WPS files array missing")?.as_slice())
}
pub(crate) fn verify_existing_empty_trial(expected:&ExpectedTrialFolder,metadata:&[u8],listing:&[u8])->Result<()>{
    ensure!(expected.parent>0,"strict WPS trial child must not be a root");
    exact_folder(body(&raw_json(metadata)?)?,expected)?;
    ensure!(terminal_single_page(&raw_json(listing)?)?.is_empty(),"strict WPS test folder not empty");
    Ok(())
}
// Require the exact non-root approved parent itself to be empty. This
// intentionally refuses shared/nonempty parents rather than browsing siblings.
// Account binding strings contain only opaque independently qualified evidence,
// not credentials, and do not by themselves authorize a real provider request.
pub(crate) struct PreparedTrialCreate {parent:ExpectedTrialFolder,name:String,binding:String}
pub(crate) struct UnverifiedCreatedTrial {parent:ExpectedTrialFolder,child:ExpectedTrialFolder,binding:String}
impl PreparedTrialCreate{
    pub(crate) fn prepare(parent:ExpectedTrialFolder,name:String,binding:String,meta:&[u8],list:&[u8])->Result<Self>{
        let nonce=name.strip_prefix("CloudSync-Test-").context("strict WPS trial name invalid")?;
        ensure!(nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&
            binding.len()==64&&binding.bytes().all(|b|b.is_ascii_hexdigit()),"strict WPS trial binding invalid");
        exact_folder(body(&raw_json(meta)?)?,&parent)?;
        ensure!(terminal_single_page(&raw_json(list)?)?.is_empty(),"strict WPS approved parent not empty");
        Ok(Self{parent,name,binding})
    }
    // For a future ONLY durably armed, once-submitted documented POST,
    // require actual returned positive ID; no same-name discovery/fallback.
    pub(crate) fn observe_create_response(self,raw:&[u8])->Result<UnverifiedCreatedTrial>{
        let root=raw_json(raw)?;let item=body(&root)?;
        let child_id=id(item)?;
        ensure!(child_id!=self.parent.id,"strict WPS create returned parent ID");
        let child=ExpectedTrialFolder{group:self.parent.group,parent:self.parent.id,id:child_id,name:self.name};
        exact_folder(item,&child)?;
        Ok(UnverifiedCreatedTrial{parent:self.parent,child,binding:self.binding})
    }
}
impl UnverifiedCreatedTrial{
    pub(crate) fn verify(self,meta:&[u8],parent_list:&[u8],child_list:&[u8])->Result<(ExpectedTrialFolder,String)>{
        verify_existing_empty_trial(&self.child,meta,child_list)?;
        let raw=raw_json(parent_list)?;let rows=terminal_single_page(&raw)?;
        ensure!(rows.len()==1&&self.child.parent==self.parent.id,"strict WPS parent listing changed");
        exact_folder(&rows[0],&self.child)?;
        Ok((self.child,self.binding))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn folder(id:i64,parent:i64,name:&str)->ExpectedTrialFolder{ExpectedTrialFolder{group:7,parent,id,name:name.into()}}
    fn meta(f:&ExpectedTrialFolder)->Vec<u8>{serde_json::to_vec(&json!({"result":"ok","id":f.id,"groupid":f.group,"parentid":f.parent,"fname":f.name,"ftype":"folder","deleted":false})).unwrap()}
    fn page(rows:Vec<Value>)->Vec<u8>{serde_json::to_vec(&json!({"result":"ok","files":rows,"next_offset":-1})).unwrap()}
    #[test] fn strict_selection_no_fallback(){
        assert_eq!(strict_selected_test_folder(Some("folders"),Some("7:51")).unwrap(),(7,51));
        for x in ["7:0","0:51","7:51,7:52","7:51,7:51","7:51,"," 7:51","7:051","7:+51","7:51:2"]{
            assert!(strict_selected_test_folder(Some("folders"),Some(x)).is_err());
        }
        assert!(strict_selected_test_folder(Some("drive"),Some("7:51")).is_err());
        assert!(strict_selected_test_folder(None,Some("7:51")).is_err());
        assert!(strict_selected_test_folder(Some("folders"),None).is_err());
    }
    #[test] fn strict_raw_empty_scope_rejects_defaults_duplicates_and_partial(){
        let f=folder(51,11,"CloudSync-Test-0123456789abcdef0123456789abcdef");
        let m=meta(&f);let empty=page(vec![]);
        assert!(verify_existing_empty_trial(&f,&m,&empty).is_ok());
        for raw in [br#"{"result":"ok","next_offset":-1}"#.as_slice(),
            br#"{"result":"ok","files":[],"next_offset":2}"#,
            br#"{"result":"ok","files":[],"files":[],"next_offset":-1}"#,
            br#"{"result":"ok","files":[{}],"next_offset":-1}"#]{
            assert!(verify_existing_empty_trial(&f,&m,raw).is_err());
        }
        for raw in [br#"{"result":"ok","id":51,"id":52,"groupid":7,"parentid":11,"fname":"x","ftype":"folder","deleted":false}"#.as_slice(),
            br#"{"result":"ok","id":51,"groupid":7,"fname":"x","ftype":"folder","deleted":false}"#]{
            assert!(verify_existing_empty_trial(&f,raw,&empty).is_err());
        }
        assert!(verify_existing_empty_trial(&folder(51,0,"x"),&m,&empty).is_err());
    }
    #[test] fn strict_new_folder_requires_response_id_and_exact_parent_listing(){
        let parent=folder(11,0,"own-parent");let name="CloudSync-Test-0123456789abcdef0123456789abcdef";
        let child=folder(51,11,name);let empty=page(vec![]);let binding="a".repeat(64);
        let prepare=||PreparedTrialCreate::prepare(parent.clone(),name.into(),binding.clone(),&meta(&parent),&empty).unwrap();
        assert!(prepare().observe_create_response(br#"{"result":"ok"}"#).is_err());
        assert!(prepare().observe_create_response(&meta(&folder(11,11,name))).is_err());
        let row=raw_json(&meta(&child)).unwrap();
        let good=prepare().observe_create_response(&meta(&child)).unwrap().verify(&meta(&child),&page(vec![row.clone()]),&empty).unwrap();
        assert_eq!(good,(child.clone(),binding.clone()));
        assert!(prepare().observe_create_response(&meta(&child)).unwrap().verify(&meta(&child),&page(vec![row.clone(),row]),&empty).is_err());
        assert!(PreparedTrialCreate::prepare(parent.clone(),name.into(),binding,&meta(&parent),&page(vec![json!({})])).is_err());
    }
}
