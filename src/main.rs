use anyhow::{ensure,Result};
use clap::{Parser,Subcommand};
use cloudsync::{client::Client,server::Server};
use std::{path::PathBuf,time::Duration};
#[derive(Parser)]
#[command(version,about="CloudSync native file synchronization")]
struct Args{
    #[command(subcommand)]
    command:Command,
    #[arg(long,env="CLOUDSYNC_TOKEN",hide_env_values=true,global=true)]
    token:String,
}
#[derive(Subcommand)]
enum Command{
    Server{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long,default_value="127.0.0.1:8080")]listen:String,#[arg(long,default_value_t=5)]interval:u64},
    Client{#[arg(long)]root:PathBuf,#[arg(long)]state:PathBuf,#[arg(long)]server:String,#[arg(long)]once:bool,#[arg(long)]cloud_files:bool,#[arg(long,default_value="sse",value_parser=["sse","websocket","poll"])]notify:String,#[arg(long,default_value_t=5)]interval:u64},
}
fn main()->Result<()>{
    let a=Args::parse();
    match a.command{
        Command::Server{root,state,listen,interval}=>{ensure!(interval>0,"invalid interval");let s=Server::open(&root,&state,a.token)?;tokio::runtime::Runtime::new()?.block_on(s.run(&listen,Duration::from_secs(interval)))},
        Command::Client{root,state,server,once,cloud_files,notify,interval}=>{
            ensure!(interval>0,"invalid interval");let mut c=Client::open(&root,&state,server,a.token,cloud_files)?;
            if once{c.sync_once(true)}else{c.run(Duration::from_secs(interval),&notify)}
        }
    }
}
