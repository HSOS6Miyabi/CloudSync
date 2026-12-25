package com.cloudsync.wps;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
/** Defensive transport boundary for authenticated provider-issued storage tickets. */
final class HeldStoragePolicy {
 private HeldStoragePolicy(){}
 static HttpClient client(Duration timeout){
  return HttpClient.newBuilder().connectTimeout(timeout).proxy(ProxySelector.of(null)).followRedirects(HttpClient.Redirect.NEVER).build();
 }
 static boolean prohibitedHeader(String name){
  String n=name.toLowerCase(Locale.ROOT);
  return Set.of("cookie","cookie2","proxy-authorization","proxy-connection","host","forwarded").contains(n)||n.startsWith("x-forwarded-");
 }
 private static boolean dnsHost(String host){
  if(host==null||host.length()>253||host.endsWith("."))return false;
  String lower=host.toLowerCase(Locale.ROOT);
  if(lower.endsWith(".localhost")||lower.endsWith(".local")||lower.endsWith(".internal"))return false;
  String[] labels=lower.split("\\.",-1);
  if(labels.length<2||!labels[labels.length-1].matches(".*[a-z].*"))return false;
  for(String l:labels)if(l.isEmpty()||l.length()>63||!l.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?"))return false;
  return true;
 }
 static URI target(String signedUrl,String driveBase){
  final URI uri,base;
  try{uri=URI.create(signedUrl);base=URI.create(driveBase);}catch(RuntimeException ex){throw new Wps365Exception("Storage ticket target is malformed");}
  String host=uri.getHost();
  if(!uri.isAbsolute()||uri.isOpaque()||host==null||uri.getRawUserInfo()!=null||uri.getRawFragment()!=null)
   throw new Wps365Exception("Storage ticket target is not an ordinary absolute endpoint");
  boolean local="http".equalsIgnoreCase(uri.getScheme())&&"http".equalsIgnoreCase(base.getScheme())&&"127.0.0.1".equals(host)&&"127.0.0.1".equals(base.getHost())&&uri.getPort()>0&&uri.getPort()==base.getPort();
  boolean https="https".equalsIgnoreCase(uri.getScheme())&&dnsHost(host)&&(uri.getPort()==-1||uri.getPort()==443);
  if(!local&&!https)throw new Wps365Exception("Storage ticket target is outside the held transport boundary");
  String authority=host+(uri.getPort()==-1?"":":"+uri.getPort());
  if(!authority.equalsIgnoreCase(uri.getRawAuthority()))throw new Wps365Exception("Storage ticket authority is ambiguous");
  // Return exact provider-signed URI; lexical gate is not DNS pinning.
  return uri;
 }
}