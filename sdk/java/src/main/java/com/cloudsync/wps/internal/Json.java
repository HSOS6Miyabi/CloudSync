package com.cloudsync.wps.internal;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Small dependency-free JSON reader/writer used by the SDK so the library and
 * its tests run offline with only a JDK. Objects are {@code Map<String,Object>},
 * arrays are {@code List<Object>}, integral numbers are {@code Long}.
 */
public final class Json {
    private Json() {}

    public static Object parse(String text) {
        return parse(text, false);
    }

    public static Object parseStrict(String text) {
        return parse(text, true);
    }

    private static Object parse(String text, boolean rejectDuplicateKeys) {
        if (text == null) throw new IllegalArgumentException("JSON input is null");
        Parser p = new Parser(text, rejectDuplicateKeys);
        Object v = p.value();
        p.skipWs();
        if (p.pos != text.length()) throw p.error("trailing characters after JSON value");
        return v;
    }

    public static Map<String, Object> parseObject(String text) {
        Object v = parse(text, false);
        if (!(v instanceof Map<?, ?> m)) throw new IllegalArgumentException("JSON value is not an object");
        return map(m);
    }

    public static Map<String, Object> parseObjectStrict(String text) {
        Object v = parse(text, true);
        if (!(v instanceof Map<?, ?> m)) throw new IllegalArgumentException("JSON value is not an object");
        return map(m);
    }

    public static Object deepUnmodifiableCopy(Object value) {
        if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
            return value;
        }
        if (value instanceof Map<?, ?> m) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                copy.put(String.valueOf(e.getKey()), deepUnmodifiableCopy(e.getValue()));
            }
            return java.util.Collections.unmodifiableMap(copy);
        }
        if (value instanceof List<?> l) {
            List<Object> copy = new ArrayList<>(l.size());
            for (Object item : l) {
                copy.add(deepUnmodifiableCopy(item));
            }
            return java.util.Collections.unmodifiableList(copy);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> deepUnmodifiableMap(Map<String, Object> map) {
        if (map == null) return Map.of();
        return (Map<String, Object>) deepUnmodifiableCopy(map);
    }

    public static String stringify(Object value) {
        StringBuilder sb = new StringBuilder(128);
        write(sb, value);
        return sb.toString();
    }

    public static Map<String, Object> obj(Object... keyValues) {
        if ((keyValues.length & 1) != 0) throw new IllegalArgumentException("expected key/value pairs");
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) out.put(String.valueOf(keyValues[i]), keyValues[i + 1]);
        return out;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> map(Object value) {
        return value instanceof Map<?, ?> ? (Map<String, Object>) value : null;
    }

    public static Map<String, Object> map(Object value, String key) {
        if (!(value instanceof Map<?, ?> m)) return null;
        Object v = m.get(key);
        return v instanceof Map<?, ?> ? map(v) : null;
    }

    public static List<Object> list(Object value) {
        if (value instanceof List<?> l) return new ArrayList<>(l);
        if (value != null && value.getClass().isArray()) {
            int len = Array.getLength(value);
            List<Object> out = new ArrayList<>(len);
            for (int i = 0; i < len; i++) out.add(Array.get(value, i));
            return out;
        }
        return List.of();
    }

    public static List<Object> list(Map<String, Object> object, String key) {
        Object v = object == null ? null : object.get(key);
        return v instanceof List<?> ? new ArrayList<>(list(v)) : List.of();
    }

    public static String string(Object value) {
        if (value == null) return "";
        if (value instanceof String s) return s;
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        return "";
    }

    public static String string(Map<String, Object> object, String... keys) {
        if (object == null) return "";
        for (String key : keys) {
            Object v = object.get(key);
            if (v != null) {
                String s = string(v);
                if (!s.isEmpty()) return s;
            }
        }
        return "";
    }

    public static long longValue(Map<String, Object> object, String... keys) {
        if (object == null) return 0;
        for (String key : keys) {
            Object v = object.get(key);
            if (v instanceof Number n) return n.longValue();
            if (v instanceof String s) {
                try {
                    return Long.parseLong(s.trim());
                } catch (NumberFormatException ignored) {
                    // try next alias
                }
            }
        }
        return 0;
    }

    public static boolean bool(Map<String, Object> object, String... keys) {
        if (object == null) return false;
        for (String key : keys) {
            Object v = object.get(key);
            if (v instanceof Boolean b) return b;
            if (v instanceof String s) {
                if (s.equalsIgnoreCase("true")) return true;
                if (s.equalsIgnoreCase("false")) return false;
            }
            if (v instanceof Number n) return n.longValue() != 0;
        }
        return false;
    }

    private static void write(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String s) {
            writeString(sb, s);
        } else if (v instanceof Boolean || v instanceof Integer || v instanceof Long
                || v instanceof Short || v instanceof Byte || v instanceof java.math.BigInteger) {
            sb.append(v);
        } else if (v instanceof Number n) {
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) sb.append("null");
            else sb.append(n);
        } else if (v instanceof Map<?, ?> m) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, String.valueOf(e.getKey()));
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof Iterable<?> it) {
            sb.append('[');
            boolean first = true;
            for (Object o : it) {
                if (!first) sb.append(',');
                first = false;
                write(sb, o);
            }
            sb.append(']');
        } else if (v.getClass().isArray()) {
            sb.append('[');
            int n = Array.getLength(v);
            for (int i = 0; i < n; i++) {
                if (i > 0) sb.append(',');
                write(sb, Array.get(v, i));
            }
            sb.append(']');
        } else {
            writeString(sb, String.valueOf(v));
        }
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
    }

    private static final class Parser {
        private static final int MAX_DEPTH = 256;
        final String s;
        final boolean rejectDuplicateKeys;
        int pos;
        int depth;

        Parser(String s, boolean rejectDuplicateKeys) {
            this.s = s;
            this.rejectDuplicateKeys = rejectDuplicateKeys;
        }

        IllegalArgumentException error(String message) {
            return new IllegalArgumentException("Invalid JSON at offset " + pos + ": " + message);
        }

        void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        Object value() {
            skipWs();
            if (pos >= s.length()) throw error("unexpected end of input");
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> object();
                case '[' -> array();
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> number();
            };
        }

        Object literal(String text, Object val) {
            if (!s.startsWith(text, pos)) throw error("expected " + text);
            pos += text.length();
            return val;
        }

        Map<String, Object> object() {
            if (++depth > MAX_DEPTH) throw error("JSON nesting depth exceeds limit (" + MAX_DEPTH + ")");
            try {
                pos++; // {
                Map<String, Object> out = new LinkedHashMap<>();
                skipWs();
                if (pos < s.length() && s.charAt(pos) == '}') {
                    pos++;
                    return out;
                }
                while (true) {
                    skipWs();
                    if (pos >= s.length() || s.charAt(pos) != '"') throw error("expected object key");
                    String key = string();
                    skipWs();
                    if (pos >= s.length() || s.charAt(pos) != ':') throw error("expected ':'");
                    pos++;
                    if (rejectDuplicateKeys && out.containsKey(key)) {
                        throw error("duplicate object key: " + key);
                    }
                    out.put(key, value());
                    skipWs();
                    if (pos >= s.length()) throw error("unterminated object");
                    char c = s.charAt(pos++);
                    if (c == '}') return out;
                    if (c != ',') throw error("expected ',' or '}'");
                }
            } finally {
                depth--;
            }
        }

        List<Object> array() {
            if (++depth > MAX_DEPTH) throw error("JSON nesting depth exceeds limit (" + MAX_DEPTH + ")");
            try {
                pos++; // [
                List<Object> out = new ArrayList<>();
                skipWs();
                if (pos < s.length() && s.charAt(pos) == ']') {
                    pos++;
                    return out;
                }
                while (true) {
                    out.add(value());
                    skipWs();
                    if (pos >= s.length()) throw error("unterminated array");
                    char c = s.charAt(pos++);
                    if (c == ']') return out;
                    if (c != ',') throw error("expected ',' or ']'");
                }
            } finally {
                depth--;
            }
        }

        String string() {
            pos++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c != '\\') {
                    // Strict JSON forbids literal control characters inside strings.
                    if (rejectDuplicateKeys && c < 0x20) throw error("unescaped control in string");
                    sb.append(c);
                    continue;
                }
                if (pos >= s.length()) throw error("unterminated escape");
                char e = s.charAt(pos++);
                switch (e) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (pos + 4 > s.length()) throw error("short unicode escape");
                        // Integer.parseInt tolerates signs and non-ASCII digits, unlike JSON hex escapes.
                        if (rejectDuplicateKeys) {
                            for (int j = pos; j < pos + 4; j++) {
                                char h = s.charAt(j);
                                if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f')
                                        || (h >= 'A' && h <= 'F'))) {
                                    throw error("invalid unicode escape");
                                }
                            }
                        }
                        try {
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        } catch (NumberFormatException ex) {
                            throw error("invalid unicode escape");
                        }
                        pos += 4;
                    }
                    default -> throw error("invalid escape");
                }
            }
            throw error("unterminated string");
        }

        private boolean digit() {
            return pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9';
        }

        // Strict number grammar is independent of permissive legacy token scanning.
        // Keep the existing Long/Double representation and overflow behavior;
        // do not silently turn otherwise-valid encodings into a new numeric type.
        private Object strictNumber() {
            int start = pos;
            if (pos < s.length() && s.charAt(pos) == '-') pos++;
            if (!digit()) throw error("expected an integer digit");
            if (s.charAt(pos) == '0') {
                pos++;
                if (digit()) throw error("leading zero in number");
            } else {
                while (digit()) pos++;
            }
            boolean decimal = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                decimal = true;
                pos++;
                if (!digit()) throw error("expected a fraction digit");
                while (digit()) pos++;
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                decimal = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                if (!digit()) throw error("expected an exponent digit");
                while (digit()) pos++;
            }
            String raw = s.substring(start, pos);
            try {
                if (!decimal) return Long.parseLong(raw);
                return Double.parseDouble(raw);
            } catch (NumberFormatException ex) {
                throw error("invalid number " + raw);
            }
        }

        Object number() {
            if (rejectDuplicateKeys) return strictNumber();
            int start = pos;
            if (pos < s.length() && (s.charAt(pos) == '-' || s.charAt(pos) == '+')) pos++;
            boolean decimal = false;
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c >= '0' && c <= '9') pos++;
                else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    decimal = true;
                    pos++;
                } else break;
            }
            if (start == pos) throw error("expected a JSON value");
            String raw = s.substring(start, pos);
            try {
                if (!decimal) return Long.parseLong(raw);
                return Double.parseDouble(raw);
            } catch (NumberFormatException ex) {
                throw error("invalid number " + raw);
            }
        }
    }
}
