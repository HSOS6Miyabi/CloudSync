use wps365_sdk::{Config,transform::{TransformConfig,CompressMode}};
fn synthetic()->TransformConfig{TransformConfig{encrypt:true,compress:CompressMode::Gzip,crypt_password:"synthetic-inline-password-not-secret".into(),crypt_password2:Some("synthetic-inline-salt-not-secret".into()),gzip_level:6}}
fn check_no_inline(c:&Config){assert!(!c.options.contains_key("transform_crypt_password"));assert!(!c.options.contains_key("transform_crypt_password2"));let s=serde_json::to_string(c).unwrap();assert!(!s.contains("synthetic-inline-password-not-secret"));assert!(!s.contains("synthetic-inline-salt-not-secret"));}
#[test]fn switching_to_reference_removes_legacy_inline_and_prevents_reintroduction(){
 let t=synthetic();let legacy=Config::wps().with_transform(&t);assert!(legacy.options.contains_key("transform_crypt_password")&&legacy.options.contains_key("transform_crypt_password2"));
 let c=legacy.clone().with_transform_secrets_from_env_only("SYNTHETIC_PASSWORD_ENV",Some("SYNTHETIC_SALT_ENV"));check_no_inline(&c);
 let c=c.with_transform_without_duplicate_inline_secrets(&t);check_no_inline(&c);assert_eq!(c.credentials.get("transform_crypt_password").unwrap(),"SYNTHETIC_PASSWORD_ENV");assert_eq!(c.credentials.get("transform_crypt_password2").unwrap(),"SYNTHETIC_SALT_ENV");
 let c=legacy.with_transform_secrets_from_env_only("SYNTHETIC_PASSWORD_ENV",None).with_transform_without_duplicate_inline_secrets(&t);check_no_inline(&c);assert!(!c.credentials.contains_key("transform_crypt_password2"));
 let mut salt_only=Config::wps().with_transform(&t);salt_only.credentials.insert("transform_crypt_password2".into(),"SYNTHETIC_SALT_ENV".into());let salt_only=salt_only.with_transform_without_duplicate_inline_secrets(&t);assert!(salt_only.options.contains_key("transform_crypt_password"));assert!(!salt_only.options.contains_key("transform_crypt_password2"));
}
#[test]fn debug_never_prints_option_values_or_credential_reference_values(){
 let c=Config::wps().with_transform(&synthetic()).with_option("cookie","synthetic-cookie-sensitive-value").with_option("unrecognized","synthetic-other-sensitive-value").with_option("scope","folders");
 let mut c=c;c.credentials.insert("cookie".into(),"SYNTHETIC_ENV_REFERENCE_PRIVATE".into());let out=format!("{c:?}");
 for needle in ["synthetic-inline-password-not-secret","synthetic-inline-salt-not-secret","synthetic-cookie-sensitive-value","synthetic-other-sensitive-value","SYNTHETIC_ENV_REFERENCE_PRIVATE","folders"]{assert!(!out.contains(needle),"debug leaked fixture value");}
 assert!(out.contains("cookie")&&out.contains("scope")&&out.contains("transform_crypt_password"));
}
#[test]fn legacy_inline_read_and_reference_resolution_unchanged(){
 let t=synthetic();let c=Config::wps().with_transform(&t);let roundtrip:Config=serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();let decoded=TransformConfig::from_options(&roundtrip.options,&roundtrip.credentials).unwrap();assert_eq!(decoded,t);
 struct Clean(String,String);impl Drop for Clean{fn drop(&mut self){std::env::remove_var(&self.0);std::env::remove_var(&self.1);}}
 let suffix=std::process::id();let p=format!("DOT_CS_SYNTHETIC_REF_PASS_{suffix}");let s=format!("DOT_CS_SYNTHETIC_REF_SALT_{suffix}");std::env::set_var(&p,"synthetic-env-password");std::env::set_var(&s,"synthetic-env-salt");let _clean=Clean(p.clone(),s.clone());
 let c=c.with_transform_secrets_from_env(&p,Some(&s));assert_eq!(c.options,t.to_options());let parsed=TransformConfig::from_options(&c.options,&c.credentials).unwrap();assert_eq!(parsed.crypt_password,"synthetic-env-password");assert_eq!(parsed.crypt_password2.as_deref(),Some("synthetic-env-salt"));assert!(parsed.encrypt);
}

#[test]
fn legacy_reference_builders_preserve_inline_and_salt_fallback(){
 let t=synthetic();
 let suffix=std::process::id();let p=format!("DOT_CS_COMPAT_REF_PASS_{suffix}");let s=format!("DOT_CS_COMPAT_REF_SALT_{suffix}");
 assert!(std::env::var_os(&p).is_none()&&std::env::var_os(&s).is_none());
 struct Clean(String,String);impl Drop for Clean{fn drop(&mut self){std::env::remove_var(&self.0);std::env::remove_var(&self.1);}}
 let _clean=Clean(p.clone(),s.clone());
 std::env::set_var(&p,"synthetic-reference-password");std::env::set_var(&s,"synthetic-reference-salt");
 let c=Config::wps().with_transform(&t).with_transform_secrets_from_env(&p,Some(&s));
 assert_eq!(c.options,t.to_options());assert_eq!(c.credentials.get("transform_crypt_password"),Some(&p));assert_eq!(c.credentials.get("transform_crypt_password2"),Some(&s));
 let changed=TransformConfig{crypt_password:"synthetic-revised-inline-password".into(),crypt_password2:Some("synthetic-revised-inline-salt".into()),..t.clone()};
 let both=c.with_transform(&changed);
 assert_eq!(both.options,changed.to_options());
 let restored:Config=serde_json::from_str(&serde_json::to_string(&both).unwrap()).unwrap();
 let decoded=TransformConfig::from_options(&restored.options,&restored.credentials).unwrap();
 assert_eq!(decoded.crypt_password,"synthetic-reference-password");assert_eq!(decoded.crypt_password2.as_deref(),Some("synthetic-reference-salt"));
 let no_salt=restored.with_transform_secrets_from_env(&p,None);
 assert_eq!(no_salt.options,changed.to_options());assert!(!no_salt.credentials.contains_key("transform_crypt_password2"));
 let decoded=TransformConfig::from_options(&no_salt.options,&no_salt.credentials).unwrap();
 assert_eq!(decoded.crypt_password,"synthetic-reference-password");assert_eq!(decoded.crypt_password2.as_deref(),Some("synthetic-revised-inline-salt"));
}