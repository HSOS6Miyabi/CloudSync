package com.cloudsync.wps;

import com.cloudsync.wps.internal.Json;
import com.cloudsync.wps.model.WpsFile;
import java.util.List;
import java.util.Map;

/** Closed response identity rules for listing and a completed upload. No I/O. */
final class WpsResponseContracts {
    private WpsResponseContracts() {}
    private static WpsApiException invalid(String category, String message) {
        return new WpsApiException(200, category, message);
    }
    private static long exactLong(Object value, boolean terminal, String category) {
        long result;
        if (value instanceof Long || value instanceof Integer || value instanceof Short || value instanceof Byte) {
            result = ((Number)value).longValue();
        } else if (value instanceof String s && (s.matches("0|[1-9][0-9]*") || (terminal && s.equals("-1")))) {
            try { result = Long.parseLong(s); }
            catch (NumberFormatException ex) { throw invalid(category, "WPS response contains an out-of-range integer"); }
        } else {
            throw invalid(category, "WPS response contains a missing or non-integral identity");
        }
        if (result < 0 && !(terminal && result == -1))
            throw invalid(category, "WPS response contains an invalid negative identity");
        return result;
    }
    private static Long optionalLong(Map<String,Object> info, String category, String... keys) {
        Long result = null;
        for (String key : keys) {
            if (!info.containsKey(key)) continue;
            long value = exactLong(info.get(key), false, category);
            if (result != null && result.longValue() != value)
                throw invalid(category, "WPS response contains conflicting identity aliases");
            result = value;
        }
        return result;
    }
    private static long requiredLong(Map<String,Object> info, String category, boolean positive, String... keys) {
        Long value = optionalLong(info, category, keys);
        if (value == null || (positive && value <= 0))
            throw invalid(category, "WPS response omits a required identity");
        return value;
    }
    private static String optionalText(Map<String,Object> info, String category, String... keys) {
        String result = null;
        for (String key : keys) {
            if (!info.containsKey(key)) continue;
            Object value = info.get(key);
            if (!(value instanceof String s) || s.isEmpty())
                throw invalid(category, "WPS response contains an invalid text identity");
            if (result != null && !result.equals(s))
                throw invalid(category, "WPS response contains conflicting text aliases");
            result = s;
        }
        return result;
    }
    private static String requiredText(Map<String,Object> info, String category, String... keys) {
        String result=optionalText(info,category,keys);
        if(result==null)throw invalid(category,"WPS response omits a required text identity");
        return result;
    }
    record ListPage(long next, List<?> files) {}
    static ListPage listing(Map<String,Object> response) { return listing(response,true); }
    static ListPage listing(Map<String,Object> response, boolean requireTerminal) {
        Object files = response.get("files");
        if (!(files instanceof List<?> rows))
            throw invalid("invalidPagination","WPS listing omitted the files array; refusing a partial snapshot");
        // FilesEnvelope requires files but not next_offset. The old public
        // listing treated an omitted marker as terminal; do not use that
        // observation as completeness evidence for reconciliation/mutation.
        long next = !requireTerminal&&!response.containsKey("next_offset") ? -1 :
                exactLong(response.get("next_offset"), true, "invalidPagination");
        return new ListPage(next, rows);
    }
    static Map<String,Object> listedObject(Object row) {
        Map<String,Object> info = Json.map(row);
        if (info == null) throw invalid("invalidPagination","WPS listing contains a non-object file row");
        requiredLong(info,"invalidPagination",true,"id","Id","fileid","fileId","FileId","file_id");
        return info;
    }
    // The endpoint itself supplies the requested parent/group scope. Older
    // rows may omit those aliases, but strict observation cannot accept an
    // explicit conflicting scope or an inconsistent repeated ID.
    static void verifyListedScope(Map<String,Object> info,long group,long parent,Map<Long,Map<String,Object>> observed) {
        String category="invalidPagination";
        Long g=optionalLong(info,category,"groupid","groupId","GroupId","group_id");
        Long p=optionalLong(info,category,"parentid","parentId","ParentId","parent_id");
        if((g!=null&&g!=group)||(p!=null&&p!=parent))
            throw invalid(category,"WPS listing row contradicts requested folder scope");
        long id=requiredLong(info,category,true,"id","Id","fileid","fileId","FileId","file_id");
        Map<String,Object> prior=observed.putIfAbsent(id,info);
        if(prior!=null&&!prior.equals(info))throw invalid(category,"WPS listing repeated conflicting file identity");
    }
    static void metadataIdentity(Map<String,Object> info,long requestedId) {
        if(requiredLong(info,"invalidMetadata",true,"id","Id","fileid","fileId","FileId","file_id")!=requestedId)
            throw invalid("invalidMetadata","WPS metadata did not match requested file identity");
    }
    static void admitUpdate(long group,long parent,String name,WpsFile existing) {
        if(existing==null)return;
        if(existing.id()<=0||existing.groupId()!=group||existing.parentId()!=parent||!name.equals(existing.name())||
                !"file".equalsIgnoreCase(existing.type())||existing.deleted()||existing.fver()<=0||existing.size()<0||
                existing.sha1()==null||!existing.sha1().matches("[0-9a-fA-F]{40}"))
            throw invalid("versionConflict","WPS previously observed target identity is incomplete or outside requested scope");
    }
    static void verifyUpdate(Map<String,Object> info,WpsFile existing) {
        String failure="versionConflict";
        metadataIdentity(info,existing.id());
        long group=requiredLong(info,failure,true,"groupid","groupId","GroupId","group_id");
        long parent=requiredLong(info,failure,false,"parentid","parentId","ParentId","parent_id");
        long version=requiredLong(info,failure,true,"fver","version","Version");
        long size=requiredLong(info,failure,false,"fsize","size","Size");
        String name=requiredText(info,failure,"fname","name","Name","file_name");
        String type=requiredText(info,failure,"ftype","filetype","type","Type");
        String sha=requiredText(info,failure,"fsha","sha1","hex_sha1","HexSha1","file_sha1");
        boolean sawDeleted=false;
        for(String key:List.of("deleted","Deleted"))if(info.containsKey(key)){
            sawDeleted=true;
            if(!Boolean.FALSE.equals(info.get(key)))throw invalid(failure,"WPS target is deleted or live state unverified");
        }
        if(!sawDeleted||!"file".equalsIgnoreCase(type)||group!=existing.groupId()||parent!=existing.parentId()||
                version!=existing.fver()||size!=existing.size()||!name.equals(existing.name())||
                !sha.matches("[0-9a-fA-F]{40}")||!sha.equalsIgnoreCase(existing.sha1()))
            throw invalid(failure,"WPS target scope, live state, version or bytes changed before update");
    }
    record CommitIdentity(long id,long version,Long group,Long parent,String name,String sha1,Long size,Map<String,Object> raw) {
        boolean needsMetadata(){return group==null||parent==null||name==null||sha1==null||size==null;}
    }
    static CommitIdentity commitIdentity(Map<String,Object> response) {
        String failure="commitResponseUnverified";
        Map<String,Object> nested=Json.map(response.get("result"));
        boolean top=response.containsKey("fileinfo"), inner=nested!=null&&nested.containsKey("fileinfo");
        // HEAD accepted a data object or a direct id/fileid response as well
        // as fileinfo. Preserve those legitimate forms, not name-based guesses.
        boolean data=response.containsKey("data");
        boolean direct=response.containsKey("id")||response.containsKey("fileid");
        if ((top?1:0)+(inner?1:0)+(data?1:0)+(direct?1:0)!=1)
            throw invalid(failure,"WPS commit file identity is absent or ambiguous; remote outcome unverified");
        Map<String,Object> info=top?Json.map(response.get("fileinfo")):
                inner?Json.map(nested.get("fileinfo")):data?Json.map(response.get("data")):response;
        if(info==null) throw invalid(failure,"WPS commit file identity is malformed; remote outcome unverified");
        long id=requiredLong(info,failure,true,"id","Id","fileid","fileId","FileId","file_id");
        long version=requiredLong(info,failure,true,"fver","version","Version");
        Long group=optionalLong(info,failure,"groupid","groupId","GroupId","group_id");
        if(group!=null&&group<=0)throw invalid(failure,"WPS commit group identity is invalid");
        Long parent=optionalLong(info,failure,"parentid","parentId","ParentId","parent_id");
        String name=optionalText(info,failure,"fname","name","Name","file_name");
        String sha=optionalText(info,failure,"fsha","sha1","hex_sha1","HexSha1","file_sha1");
        if(sha!=null&&!sha.matches("[0-9a-fA-F]{40}"))throw invalid(failure,"WPS commit SHA-1 is malformed; remote outcome unverified");
        Long size=optionalLong(info,failure,"fsize","size","Size");
        for(String key:List.of("ftype","filetype","type","Type")){
            if(info.containsKey(key)&&(!(info.get(key) instanceof String s)||!"file".equalsIgnoreCase(s)))
                throw invalid(failure,"WPS commit did not identify an ordinary file");
        }
        for(String key:List.of("deleted","Deleted")){
            if(info.containsKey(key)&&!Boolean.FALSE.equals(info.get(key)))
                throw invalid(failure,"WPS commit did not identify a live file");
        }
        return new CommitIdentity(id,version,group,parent,name,sha,size,info);
    }
    static void verify(CommitIdentity identity,long group,long parent,String name,long expectedSize,String sha1,WpsFile existing) {
        if((identity.group()!=null&&identity.group()!=group)||(identity.parent()!=null&&identity.parent()!=parent)||
                (identity.name()!=null&&!identity.name().equals(name))||
                (identity.sha1()!=null&&!identity.sha1().equalsIgnoreCase(sha1))||(identity.size()!=null&&identity.size()!=expectedSize)||
                (existing!=null&&(identity.id()!=existing.id()||identity.version()<=existing.fver())))
            throw invalid("commitResponseUnverified","WPS commit identity does not match the requested file; remote outcome unverified");
    }
    static WpsFile confirmedFile(CommitIdentity identity) {
        if(identity.needsMetadata()) throw invalid("commitResponseUnverified","WPS committed file identity or size not verified");
        return new WpsFile(identity.id(),identity.group(),identity.parent(),identity.name(),identity.size(),"file",
                Json.longValue(identity.raw(),"ctime","CTime"),Json.longValue(identity.raw(),"mtime","MTime"),
                identity.version(),identity.sha1(),false);
    }
}