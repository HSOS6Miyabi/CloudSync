// Future host-only synthetic route; no HTTP, IO, SDK public API or
// production authorization. Existing fixture tests remain independent.
#[path = "fixtures/strict_trial_scope_future.rs"]
mod strict_trial_scope;
#[cfg(test)]
mod tests {
    use super::strict_trial_scope::{strict_selected_test_folder,verify_existing_empty_trial,ExpectedTrialFolder};
    use anyhow::{ensure,Result};
    use std::collections::BTreeSet;

    #[derive(Default)]
    struct SyntheticLedger { armed:BTreeSet<(i64,i64)>, uncertain:bool }
    #[derive(Default)]
    struct Mock { attempts:usize }
    impl Mock {
        fn submit_once(&mut self,positive_ack:bool)->Result<()> {
            self.attempts+=1;
            ensure!(positive_ack,"synthetic acknowledgment unknown");
            Ok(())
        }
    }
    // Synthetic in-memory ledger models durable CAS only; no real restart
    // persistence or remote call. Key is fixed scope, not a caller nonce.
    fn route(ledger:&mut SyntheticLedger,mock:&mut Mock,owner_verified:bool,
        generation:u64,expected_generation:u64,scope:Option<&str>,folders:Option<&str>,
        expected:&ExpectedTrialFolder,meta:&[u8],list:&[u8],positive_ack:bool)->Result<()> {
        ensure!(owner_verified&&generation>0&&generation==expected_generation,"synthetic admission unavailable");
        let selected=strict_selected_test_folder(scope,folders)?;
        ensure!(selected==(expected.group,expected.id),"synthetic selected scope mismatch");
        verify_existing_empty_trial(expected,meta,list)?;
        ensure!(!ledger.uncertain,"synthetic ledger uncertain");
        ensure!(ledger.armed.insert((expected.group,expected.id)),"synthetic scope already armed");
        mock.submit_once(positive_ack)
    }
    fn expected()->ExpectedTrialFolder{ExpectedTrialFolder{group:7,parent:11,id:51,name:"CloudSync-Test-0123456789abcdef0123456789abcdef".into()}}
    const META:&[u8]=br#"{"result":"ok","id":51,"groupid":7,"parentid":11,"fname":"CloudSync-Test-0123456789abcdef0123456789abcdef","ftype":"folder","deleted":false}"#;
    const EMPTY:&[u8]=br#"{"result":"ok","files":[],"next_offset":-1}"#;
    #[test]
    fn strict_route_no_owner_or_bad_evidence_zero_dispatch(){
        let mut ledger=SyntheticLedger::default();let mut mock=Mock::default();let e=expected();
        for (owner,generation,scope,folders,list) in [
            (false,1,Some("folders"),Some("7:51"),EMPTY),
            (true,2,Some("folders"),Some("7:51"),EMPTY),
            (true,1,Some("drive"),Some("7:51"),EMPTY),
            (true,1,Some("folders"),Some("7:0"),EMPTY),
            (true,1,Some("folders"),Some("7:51,7:52"),EMPTY),
            (true,1,Some("folders"),Some("7:52"),EMPTY),
            (true,1,Some("folders"),Some("7:51"),br#"{"result":"ok","files":[],"files":[],"next_offset":-1}"#.as_slice()),
            (true,1,Some("folders"),Some("7:51"),br#"{"result":"ok","files":[],"next_offset":2}"#.as_slice()),
            (true,1,Some("folders"),Some("7:51"),br#"{"result":"ok","files":[{}],"next_offset":-1}"#.as_slice()),
        ]{assert!(route(&mut ledger,&mut mock,owner,generation,1,scope,folders,&e,META,list,true).is_err());}
        ledger.uncertain=true;
        assert!(route(&mut ledger,&mut mock,true,1,1,Some("folders"),Some("7:51"),&e,META,EMPTY,true).is_err());
        assert_eq!(mock.attempts,0);assert!(ledger.armed.is_empty());
    }
    #[test]
    fn strict_route_once_arm_survives_lost_ack_in_synthetic_store(){
        let mut ledger=SyntheticLedger::default();let mut mock=Mock::default();let e=expected();
        assert!(route(&mut ledger,&mut mock,true,1,1,Some("folders"),Some("7:51"),&e,META,EMPTY,false).is_err());
        assert_eq!(mock.attempts,1);
        // Reconstructed entry reuses same simulated disposition store.
        let mut restarted_mock=Mock::default();
        assert!(route(&mut ledger,&mut restarted_mock,true,1,1,Some("folders"),Some("7:51"),&e,META,EMPTY,true).is_err());
        assert_eq!(restarted_mock.attempts,0);
        assert!(route(&mut ledger,&mut restarted_mock,true,2,2,Some("folders"),Some("7:51"),&e,META,EMPTY,true).is_err());
        assert_eq!(restarted_mock.attempts,0);
    }
    #[test]
    fn strict_route_positive_synthetic_dispatch_exactly_once(){
        let mut ledger=SyntheticLedger::default();let mut mock=Mock::default();let e=expected();
        assert!(route(&mut ledger,&mut mock,true,1,1,Some("folders"),Some("7:51"),&e,META,EMPTY,true).is_ok());
        assert!(route(&mut ledger,&mut mock,true,1,1,Some("folders"),Some("7:51"),&e,META,EMPTY,true).is_err());
        assert_eq!(mock.attempts,1);
    }
}