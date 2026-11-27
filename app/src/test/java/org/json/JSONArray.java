package org.json;
import java.util.ArrayList;
import java.util.List;
public class JSONArray {
    private final List<Object> list = new ArrayList<>();
    public JSONArray put(Object v) { list.add(v); return this; }
    public JSONArray put(int v) { list.add(Integer.valueOf(v)); return this; }
    public JSONArray put(long v) { list.add(Long.valueOf(v)); return this; }
    public JSONArray put(boolean v) { list.add(Boolean.valueOf(v)); return this; }
    public int length() { return list.size(); }
    public Object get(int i) { return list.get(i); }
    public JSONObject getJSONObject(int i) { return (JSONObject) list.get(i); }
    public String getString(int i) { return String.valueOf(list.get(i)); }
    public boolean optBoolean(int i, boolean d) { Object o=list.get(i); return o instanceof Boolean ? (Boolean)o : d; }
    @Override public String toString() {
        StringBuilder sb = new StringBuilder("[");
        for (int i=0;i<list.size();i++){ if(i>0) sb.append(',');
            Object v=list.get(i);
            if (v instanceof JSONObject || v instanceof JSONArray) sb.append(v.toString());
            else if (v instanceof Number || v instanceof Boolean) sb.append(v);
            else sb.append('"').append(JSONObject.esc(String.valueOf(v))).append('"');
        }
        return sb.append(']').toString();
    }
}
