package com.cloudsync.wps;
import java.net.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
public final class HeldStoragePolicyTest{
 static void check(boolean v){if(!v)throw new AssertionError("held storage policy");}
 static void reject(String uri,String base){try{HeldStoragePolicy.target(uri,base);}catch(Wps365Exception expected){return;}throw new AssertionError("unqualified target accepted");}
 public static void main(String[] args){
  var c=HeldStoragePolicy.client(Duration.ofSeconds(1));
  check(c.cookieHandler().isEmpty()&&c.authenticator().isEmpty()&&c.followRedirects()==HttpClient.Redirect.NEVER);
  check(c.proxy().orElseThrow().select(URI.create("https://storage.example.invalid")).equals(java.util.List.of(Proxy.NO_PROXY)));
  var uri="https://signed.example.invalid/path?signature=synthetic-only";
  check(HeldStoragePolicy.target(uri,"https://api.example.invalid").toString().equals(uri));
  check(HeldStoragePolicy.target("https://signed.example.invalid:443/path","https://api.example.invalid")!=null);
  check(HeldStoragePolicy.target("http://127.0.0.1:34567/storage/test","http://127.0.0.1:34567")!=null);
  reject("http://127.0.0.1:34568/storage/test","http://127.0.0.1:34567");
  reject("http://signed.example.invalid/path","https://api.example.invalid");
  reject("https://user@signed.example.invalid/path","https://api.example.invalid");
  reject("https://signed.example.invalid/path#fragment","https://api.example.invalid");
  reject("https://signed.example.invalid:8443/path","https://api.example.invalid");
  reject("https://127.0.0.1/path","https://api.example.invalid");
  reject("https://[::1]/path","https://api.example.invalid");
  reject("https://host.local/path","https://api.example.invalid");
  reject("https://single/path","https://api.example.invalid");
  reject("https://signed.example.invalid./path","https://api.example.invalid");
  for(String h:new String[]{"Cookie","Cookie2","Proxy-Authorization","Host","Forwarded","X-Forwarded-Host"})check(HeldStoragePolicy.prohibitedHeader(h));
  check(!HeldStoragePolicy.prohibitedHeader("Authorization")); // request-specific signed storage header only
  System.out.println("PASS held storage direct proxy/no ambient auth/no redirect and lexical endpoint policy");
 }
}