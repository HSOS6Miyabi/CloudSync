fn main(){
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("windows"){
        let mut build=cc::Build::new();
        build.cpp(true).file("native/cloud.cpp").file("native/shell.cpp").file("native/signature.cpp")
            .flag_if_supported("/std:c++20").flag_if_supported("/we4129").flag_if_supported("/EHsc");
        let compiler=build.get_compiler();
        for (key,value) in compiler.env(){
            if key.to_string_lossy().eq_ignore_ascii_case("INCLUDE"){
                for dir in std::env::split_paths(value){
                    if let Some(parent)=dir.parent(){
                        let cpp=parent.join("cppwinrt");
                        if cpp.join("winrt/Windows.Storage.Provider.h").is_file(){build.include(cpp);}
                    }
                }
            }
        }
        if let (Some(sdk),Some(version))=(std::env::var_os("WindowsSdkDir"),std::env::var_os("WindowsSDKVersion")){
            build.include(std::path::PathBuf::from(sdk).join("Include").join(version).join("cppwinrt"));
        }
        build.compile("cloudsync_cf");
        println!("cargo:rustc-link-lib=windowsapp");
        println!("cargo:rustc-link-lib=CldApi");
        println!("cargo:rustc-link-lib=Advapi32");
        println!("cargo:rustc-link-lib=Wintrust");
        println!("cargo:rustc-link-lib=Crypt32");
        println!("cargo:rustc-link-lib=Bcrypt");
    }
    println!("cargo:rerun-if-changed=native/cloud.cpp");
    println!("cargo:rerun-if-changed=native/shell.cpp");
    println!("cargo:rerun-if-changed=native/shell_selection_scope.inc");
    println!("cargo:rerun-if-changed=native/signature.cpp");
}
