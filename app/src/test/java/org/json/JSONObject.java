package org.json;
import java.util.LinkedHashMap;
import java.util.Map;
public class JSONObject {
    private final Map<String,Object> map = new LinkedHashMap<>();
    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }
    public JSONObject put(String k, int v) throws JSONException { map.put(k, Integer.valueOf(v)); return this; }
    public JSONObject put(String k, long v) throws JSONException { map.put(k, Long.valueOf(v)); return this; }
    public JSONObject put(String k, boolean v) throws JSONException { map.put(k, Boolean.valueOf(v)); return this; }
    public Object opt(String k) { return map.get(k); }
    public String optString(String k, String d) { Object o = map.get(k); return o == null ? d : String.valueOf(o); }
    public JSONObject optJSONObject(String k) { Object o = map.get(k); return o instanceof JSONObject ? (JSONObject)o : null; }
    public JSONArray optJSONArray(String k) { Object o = map.get(k); return o instanceof JSONArray ? (JSONArray)o : null; }
    public boolean has(String k){ return map.containsKey(k); }
    public Map<String,Object> rawMap(){ return map; }
    @Override public String toString() {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String,Object> e : map.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(esc(e.getKey())).append('"').append(':');
            sb.append(stringify(e.getValue()));
        }
        return sb.append('}').toString();
    }
    private static String stringify(Object v) {
        if (v == null) return "null";
        if (v instanceof JSONObject || v instanceof JSONArray) return v.toString();
        if (v instanceof Number || v instanceof Boolean) return String.valueOf(v);
        return '"' + esc(String.valueOf(v)) + '"';
    }
    static String esc(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i=0;i<s.length();i++){ char c=s.charAt(i);
            switch(c){case '"':sb.append("\\\"");break;case '\\':sb.append("\\\\");break;
                case '\n':sb.append("\\n");break;case '\r':sb.append("\\r");break;case '\t':sb.append("\\t");break;
                default: if(c<0x20||c>0x7e) sb.append(String.format("\\u%04x",(int)c)); else sb.append(c);} }
        return sb.toString();
    }
}
