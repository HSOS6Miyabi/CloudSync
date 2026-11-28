fn main(){
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("windows"){
        cc::Build::new().cpp(true).file("native/cloud.cpp").file("native/signature.cpp").flag_if_supported("/std:c++17").flag_if_supported("/we4129").compile("cloudsync_cf");
        println!("cargo:rustc-link-lib=CldApi");
        println!("cargo:rustc-link-lib=Advapi32");
        println!("cargo:rustc-link-lib=Wintrust");
        println!("cargo:rustc-link-lib=Crypt32");
        println!("cargo:rustc-link-lib=Bcrypt");
    }
    println!("cargo:rerun-if-changed=native/cloud.cpp");
    println!("cargo:rerun-if-changed=native/signature.cpp");
}
