//! Shared CLI projection of the four Native connection security choices.
use cloudsync_transfer_io::connection_security::ConnectionSecurity;

#[derive(clap::Args,Clone,Copy,Debug)]
pub struct NativeConnectionSecurityArgs{
    #[arg(long,action=clap::ArgAction::Set,default_value_t=ConnectionSecurity::default().ignore_tls_certificate_errors)]
    ignore_tls_certificate_errors:bool,
    #[arg(long,action=clap::ArgAction::Set,default_value_t=ConnectionSecurity::default().follow_redirects)]
    follow_redirects:bool,
    #[arg(long,action=clap::ArgAction::Set,default_value_t=ConnectionSecurity::default().allow_cross_domain_redirects)]
    allow_cross_domain_redirects:bool,
    #[arg(long,action=clap::ArgAction::Set,default_value_t=ConnectionSecurity::default().allow_credential_forwarding)]
    allow_credential_forwarding:bool,
}
impl From<NativeConnectionSecurityArgs> for ConnectionSecurity{
    fn from(args:NativeConnectionSecurityArgs)->Self{
        Self{ignore_tls_certificate_errors:args.ignore_tls_certificate_errors,follow_redirects:args.follow_redirects,
            allow_cross_domain_redirects:args.allow_cross_domain_redirects,allow_credential_forwarding:args.allow_credential_forwarding}
    }
}
