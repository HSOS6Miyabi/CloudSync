package com.cloudsync.wps;

import com.cloudsync.wps.internal.Json;
import java.util.List;
import java.util.Map;

/** Synthetic grammar-only fixture; no provider, account or network. */
public final class JsonStrictGrammarContract {
    record Sample(String name, String json) {}
    private static final Sample[] VALID = {
        new Sample("zero","0"), new Sample("negative zero","-0"),
        new Sample("integer","9223372036854775807"), new Sample("negative integer","-12"),
        new Sample("fraction","-0.25"), new Sample("exponent plus","1e+2"),
        new Sample("exponent minus","1E-2"), new Sample("exponent zero","1e0"),
        new Sample("whitespace"," \r\n\t [1, true, null, false] "),
        new Sample("escaped controls","\"\\b\\f\\n\\r\\t\\u0000\\u001F\""),
        new Sample("escaped unicode ASCII hex","\"\\u4E2D\\u0061\""),
        new Sample("escape quote slash backslash","\"a\\\"\\/\\\\b\""),
        new Sample("literal non-ASCII","\"中文\""),
        new Sample("nested object","{\"n\":[-2,2.0,{\"inner\":true}],\"s\":\"x\"}"),
        new Sample("empty array","[]"), new Sample("empty object","{}"),
        new Sample("surrogate pair escapes","\"\\uD83D\\uDE00\""),
    };
    private static final Sample[] INVALID = {
        new Sample("leading plus","[+1]"), new Sample("leading zero","[01]"),
        new Sample("negative leading zero","[-01]"), new Sample("trailing decimal","[1.]"),
        new Sample("missing integer digit","[.5]"), new Sample("negative missing integer digit","[-.5]"),
        new Sample("bare minus","[-]"), new Sample("missing exponent digits","[1e]"),
        new Sample("missing signed exponent digits","[1e+]"), new Sample("decimal suffix sign","[1.2-3]"),
        new Sample("literal LF inside string","[\"a\n b\"]"), new Sample("literal TAB inside string","[\"a\t b\"]"),
        new Sample("literal NUL inside string","[\"a" + (char)0 + "b\"]"),
        new Sample("literal U+001F","[\"a" + (char)31 + "b\"]"),
        new Sample("signed unicode escape","[\"\\u+001\"]"),
        new Sample("negative unicode escape","[\"\\u-001\"]"),
        new Sample("non-ASCII unicode hex","[\"\\uＦＦ００\"]"),
        new Sample("nonhex Unicode","[\"\\uG001\"]"),
        new Sample("duplicate object key","{\"a\":0,\"a\":1}"),
        new Sample("duplicate escaped-equivalent key","{\"a\":0,\"\\u0061\":1}"),
        new Sample("object trailing comma","{\"a\":0,}"),
        new Sample("array trailing comma","[1,]"),
        new Sample("trailing junk","true x"),
        new Sample("unescaped invalid control outside","0")
    };
    private static final Sample[] LEGACY_COMPAT = {
        new Sample("legacy leading plus","[+1]"), new Sample("legacy leading zero","[01]"),
        new Sample("legacy trailing decimal","[1.]"), new Sample("legacy missing integer digit","[.5]"),
        new Sample("legacy literal LF","[\"a\n b\"]"), new Sample("legacy signed unicode","[\"\\u+001\"]"),
        new Sample("legacy duplicate object key","{\"a\":0,\"a\":1}")
    };
    private static boolean rejected(String s) {
        try { Json.parseStrict(s); return false; } catch (IllegalArgumentException expected) { return true; }
    }
    public static void main(String[] args) {
        int valid=0, invalid=0, unexpected=0, legacy=0;
        for (Sample s:VALID) { Json.parseStrict(s.json()); valid++; }
        for (Sample s:INVALID) {
            if (rejected(s.json())) invalid++;
            else { unexpected++; System.out.println("STRICT_ACCEPTED_INVALID: "+s.name()); }
        }
        for (Sample s:LEGACY_COMPAT) { Json.parse(s.json()); legacy++; }
        if (!Json.parseObjectStrict("{\"a\":1}").equals(Map.of("a",1L))) throw new AssertionError("strict object result changed");
        if (!Json.parseObject("{\"a\":0,\"a\":1}").equals(Map.of("a",1L))) throw new AssertionError("legacy duplicate last-wins changed");
        Object legacyNumbers=Json.parse("[+1,01,1.,.5]");
        if (!legacyNumbers.equals(List.of(1L,1L,1.0,0.5))) throw new AssertionError("legacy number values/types changed");
        System.out.printf("valid=%d invalid_rejected=%d malformed_accepted=%d legacy_accept=%d%n",valid,invalid,unexpected,legacy);
        if (unexpected!=0) throw new AssertionError("strict parser still accepts malformed syntax");
    }
}
