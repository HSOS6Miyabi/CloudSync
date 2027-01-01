// Detached SDK contract tests; not compiled, not a product policy integration.
// All data and key strings are public synthetic fixtures.
use std::{cell::Cell,io::Cursor};
use wps365_sdk::transform::{
    CompressModeV2,TransformV2,TransformConfigV2,RcloneCrypt,RcloneObjectMetadata,
    compress_rclone_parts,compress_rclone_zstd_parts,rclone_compress_data_name,gzip_compress,zstd_compress,CsCompHeader,CS_COMP_HEADER_SIZE,
    decompress_rclone_parts_bounded,decode_rclone_pair_to_private_stage,
    ExpectedLogical,DecodeStageLimits,RCLONE_COMPRESS_MODE_GZIP,
};
const P:&str="public-fixture-password-v1";
const S:&str="public-fixture-salt-v1";
const LIMIT:usize=8*1024*1024;
fn expected(bytes:&[u8])->ExpectedLogical{ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()}}
fn limits()->DecodeStageLimits{DecodeStageLimits{max_plain:LIMIT as u64,max_stored:LIMIT as u64,max_metadata:65536}}
fn synthetic()->Vec<u8>{b"public synthetic fixture: exact sidecar and wrong mode rejected\n".repeat(3000)}
#[test]
fn unknown_compress_option_fails_before_secret_resolution(){
    let calls=Cell::new(0);
    let invalid=TransformConfigV2::from_sources(|k|match k{
        "transform_compress"=>Some("unsupported_fixture_mode".into()),
        "transform_encrypt"=>Some("true".into()),
        _=>None,
    },|_|{calls.set(calls.get()+1);None});
    assert!(invalid.is_err());assert_eq!(calls.get(),0);
    let valid=TransformConfigV2::from_sources(|k|match k{
        "transform_compress"=>Some("zstd".into()),"transform_encrypt"=>Some("true".into()),
        "transform_crypt_password"=>Some(P.into()),"transform_crypt_password2"=>Some(S.into()),
        _=>None,
    },|_|None).unwrap();
    assert!(valid.encrypt);assert_eq!(valid.compress,CompressModeV2::Zstd);
}
#[test]
fn unknown_external_mode_and_wrong_digest_never_publish_stage(){
    let plain=synthetic();
    for parts in [compress_rclone_parts("fixture.txt",&plain,6).unwrap(),compress_rclone_zstd_parts("fixture.txt",&plain,3).unwrap()]{
        assert_eq!(decompress_rclone_parts_bounded(&parts.data_name,&parts.data,&parts.metadata,LIMIT,65536).unwrap(),plain);
        let dir=tempfile::tempdir().unwrap();let unrelated=dir.path().join("existing-fixture");std::fs::write(&unrelated,b"keep me").unwrap();
        let mut meta:RcloneObjectMetadata=serde_json::from_slice(&parts.metadata).unwrap();
        meta.mode=77;
        let malformed=serde_json::to_vec(&meta).unwrap();
        assert!(decompress_rclone_parts_bounded(&parts.data_name,&parts.data,&malformed,LIMIT,65536).is_err());
        assert!(decode_rclone_pair_to_private_stage(&parts.data_name,Cursor::new(&parts.data),&malformed,expected(&plain),limits(),dir.path()).is_err());
        let mut digest=expected(&plain);digest.blake3[0]^=1;
        assert!(decode_rclone_pair_to_private_stage(&parts.data_name,Cursor::new(&parts.data),&parts.metadata,digest,limits(),dir.path()).is_err());
        assert_eq!(std::fs::read(&unrelated).unwrap(),b"keep me");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),1);
        let good=decode_rclone_pair_to_private_stage(&parts.data_name,Cursor::new(&parts.data),&parts.metadata,expected(&plain),limits(),dir.path()).unwrap();
        assert_eq!(std::fs::read(good.path()).unwrap(),plain);drop(good);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),1);
    }
}
// These two assertions specify an independent strict external-name gate.
// Current buffered gzip only validates suffix; current private-stage accepts
// a missing encoded size. If the tests are red, preserve evidence and narrow
// the external reader contract; do not remove a prior positive control.
#[test]
fn external_gzip_filename_size_must_match_sidecar(){
    let plain=synthetic();let p=compress_rclone_parts("fixture.txt",&plain,6).unwrap();
    assert_eq!(p.metadata_struct.mode,RCLONE_COMPRESS_MODE_GZIP);
    let wrong=rclone_compress_data_name("fixture.txt",plain.len() as u64+1,RCLONE_COMPRESS_MODE_GZIP).unwrap();
    assert_ne!(p.data_name,wrong);
    assert_eq!(decompress_rclone_parts_bounded(&p.data_name,&p.data,&p.metadata,LIMIT,65536).unwrap(),plain);
    assert!(decompress_rclone_parts_bounded(&wrong,&p.data,&p.metadata,LIMIT,65536).is_err());
}
#[test]
fn external_private_stage_gzip_needs_valid_encoded_name(){
    let plain=synthetic();let p=compress_rclone_parts("fixture.txt",&plain,6).unwrap();let dir=tempfile::tempdir().unwrap();
    let good=decode_rclone_pair_to_private_stage(&p.data_name,Cursor::new(&p.data),&p.metadata,expected(&plain),limits(),dir.path()).unwrap();
    assert_eq!(std::fs::read(good.path()).unwrap(),plain);drop(good);
    assert!(decode_rclone_pair_to_private_stage("fixture.txt.gz",Cursor::new(&p.data),&p.metadata,expected(&plain),limits(),dir.path()).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),0);
}
#[test]
fn compression_then_crypt_wrong_password_or_salt_has_no_plain_output(){
    let plain=synthetic();
    for mode in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
        let cfg=TransformConfigV2{compress:mode,encrypt:true,crypt_password:P.into(),crypt_password2:Some(S.into()),gzip_level:3};
        let good=TransformV2::new(cfg.clone()).unwrap();
        let wire=good.encode_bytes(&plain).unwrap();assert!(wire.starts_with(b"RCLONE\0\0"));
        assert_eq!(good.decode_bytes(&wire).unwrap(),plain);
        let mut inner=Vec::new();RcloneCrypt::new(P,Some(S)).unwrap().decrypt(&wire[..],&mut inner).unwrap();
        let header=CsCompHeader::parse(&inner).expect("self-describing frame inside the encrypted payload");
        assert_eq!((header.codec,header.original_len),(mode,plain.len() as u64));
        // Objects written before the frame existed hold the bare stream.
        let mut bare=Vec::new();
        match mode{
            CompressModeV2::Gzip=>{gzip_compress(&plain[..],&mut bare,3).unwrap();assert!(bare.starts_with(&[0x1f,0x8b]));}
            CompressModeV2::Zstd=>{zstd_compress(&plain[..],&mut bare,3).unwrap();assert!(bare.starts_with(&[0x28,0xb5,0x2f,0xfd]));}
            _=>unreachable!()
        }
        assert_eq!(&inner[CS_COMP_HEADER_SIZE..],&bare[..]);
        let mut legacy=Vec::new();RcloneCrypt::new(P,Some(S)).unwrap().encrypt(&bare[..],&mut legacy).unwrap();
        assert_eq!(good.decode_bytes(&legacy).unwrap(),plain);
        for (password,salt) in [("wrong synthetic password",S),(P,"wrong synthetic salt")]{
            let mut bad=cfg.clone();bad.crypt_password=password.into();bad.crypt_password2=Some(salt.into());
            let bad=TransformV2::new(bad).unwrap();let mut output=Vec::new();
            assert!(bad.decode_reader(&wire[..],&mut output).is_err());assert!(output.is_empty());
        }
        assert_eq!(good.decode_bytes(&wire).unwrap(),plain);
    }
}