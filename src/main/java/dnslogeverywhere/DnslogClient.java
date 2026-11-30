package dnslogeverywhere;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * DNSlog-GO 的极简客户端：只依赖 JDK 的 HttpURLConnection，走 Java 原生网络栈，
 * 不经过 Burp 的代理，因此不会被自己的 HttpHandler 二次注入，也不会污染 Proxy history。
 * JSON 用自带的 MiniJson 解析，字段名做了兼容，缺字段不会崩。
 *
 * <p>出错时抛 {@link DnslogFault}，里面带归因、报错源码（类.方法 + 请求行）、原始报错与建议。</p>
 */
public final class DnslogClient {

    /** 最多跟几次重定向（http→https 跳转、末尾补斜杠都会用到）。 */
    private static final int MAX_REDIRECTS = 5;

    public static final class Entry {
        public final String subdomain;
        public final String ip;
        public final String time;
        public final String type;

        Entry(String subdomain, String ip, String time, String type) {
            this.subdomain = subdomain;
            this.ip = ip;
            this.time = time;
            this.type = type;
        }
    }

    private final Config cfg;

    public DnslogClient(Config cfg) {
        this.cfg = cfg;
    }

    /** 校验 token 并返回绑定的子域；失败抛 {@link DnslogFault}。 */
    public String verifyToken() throws IOException {
        final String where = "DnslogClient.verifyToken()";
        String url = cfg.baseUrl() + "/api/verifyToken";
        String body = "{\"token\":\"" + jsonEscape(cfg.token) + "\"}";
        String resp = send("POST", url, body, where);
        Map<String, Object> root = asMap(parseJson(resp, where, "POST " + url));
        if (root == null) {
            throw DnslogFault.of("返回的 JSON 不是对象（预期 {\"data\":{...}}）", where,
                    brief(resp), "确认「服务器地址」指向 DNSlog-GO 的 API 根路径（不带 /api 后缀）。");
        }
        Map<String, Object> data = asMap(get(root, "data"));
        if (data == null) {
            throw DnslogFault.of("返回里没有 data 字段（不是 DNSlog-GO 的响应）", where,
                    brief(resp), "多半是地址指到了别处（例如首页或登录页）。把地址改成 DNSlog-GO 控制台地址后重试。");
        }
        String sub = str(data, "subdomain", "domain", "name");
        if (sub == null || sub.isBlank()) {
            throw DnslogFault.of("返回的 data 里没有 subdomain 字段", where, brief(resp),
                    "token 可能失效，或服务端版本不兼容；到控制台确认 token 与回连域名。");
        }
        return sub.trim();
    }

    /** 拉取 DNS 记录列表。 */
    public List<Entry> fetchData() throws IOException {
        final String where = "DnslogClient.fetchData()";
        String url = cfg.baseUrl() + "/api/getDnsData";
        String resp = send("GET", url, null, where);
        List<Entry> out = new ArrayList<>();
        Object parsed = parseJson(resp, where, "GET " + url);
        Map<String, Object> root = asMap(parsed);
        if (root == null) {
            List<Object> arr = asList(parsed);
            if (arr == null) {
                throw DnslogFault.of("返回的 JSON 顶层既不是对象也不是列表", where, brief(resp),
                        "确认地址与 token；到浏览器里打开同一路径看看返回什么。");
            }
            return toEntries(arr, resp, where);
        }

        Object data = get(root, "data");
        List<Object> list = asList(data);
        if (list == null) {
            // 兼容 {"data":{"list":[...]}} 之类的包装
            Map<String, Object> wrap = asMap(data);
            if (wrap != null) list = asList(get(wrap, "list", "rows", "items", "records"));
        }
        if (list == null) return out;
        return toEntries(list, resp, where);
    }

    private List<Entry> toEntries(List<Object> list, String resp, String where) throws IOException {
        List<Entry> out = new ArrayList<>();
        int skipped = 0;
        for (Object item : list) {
            Map<String, Object> m = asMap(item);
            if (m == null) { skipped++; continue; }
            String sub = str(m, "subdomain", "domain", "name", "qname");
            if (sub == null || sub.isBlank()) { skipped++; continue; }
            out.add(new Entry(sub.trim(),
                    str(m, "ipaddress", "ip", "address", "remote_addr", "client_ip"),
                    str(m, "time", "created_at", "date", "timestamp"),
                    str(m, "type", "record_type")));
        }
        if (out.isEmpty() && skipped > 0) {
            throw DnslogFault.of("返回了 " + skipped + " 条记录但认不出字段名", where, brief(resp),
                    "服务端版本可能改了字段名，把这段原始返回发出来即可适配。");
        }
        return out;
    }

    /** 清空服务端记录（可选调用）。 */
    public void clean() throws IOException {
        send("GET", cfg.baseUrl() + "/api/clean", null, "DnslogClient.clean()");
    }

    // ------------------------------------------------------------------ HTTP

    /**
     * 发请求并返回响应体；遇到 301/302/303/307/308 手动跟随（最多 {@value #MAX_REDIRECTS} 次）。
     *
     * <p>为什么要自己跟：HttpURLConnection 对 POST 的 301/302 默认不跟随，
     * 于是 http→https 的强制跳转会变成一个 301 的 HTML 页，看起来就像「返回不是 JSON」。</p>
     */
    private String send(String method, String url, String body, String where) throws IOException {
        String current = url;
        String m = method;
        String b = body;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            final String endpoint = m + " " + current;
            HttpURLConnection c;
            try {
                c = open(current, m);
                if (b != null) {
                    byte[] bytes = b.getBytes(StandardCharsets.UTF_8);
                    c.setDoOutput(true);
                    c.setRequestProperty("Content-Type", "application/json");
                    c.setRequestProperty("Content-Length", String.valueOf(bytes.length));
                    try (OutputStream os = c.getOutputStream()) {
                        os.write(bytes);
                    }
                }
            } catch (IOException e) {
                throw DnslogFault.net(e, where, endpoint);
            }

            int code;
            String text;
            String location;
            try {
                code = c.getResponseCode();
                location = c.getHeaderField("Location");
                InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                text = in == null ? "" : slurp(in);
            } catch (IOException e) {
                throw DnslogFault.net(e, where, endpoint);
            } finally {
                c.disconnect();
            }

            if (isRedirect(code)) {
                if (location == null || location.isBlank()) {
                    throw DnslogFault.http("服务端返回 " + code + " 但没给 Location（无法自动跟随跳转）",
                            code, where, "响应头里缺少 Location: " + brief(text),
                            "把「服务器地址」直接改成最终地址（通常是把 http:// 改成 https://）。", endpoint);
                }
                String next = resolve(current, location);
                if (code == 303) {          // 303 See Other：语义上换成 GET，且不再带 body
                    m = "GET";
                    b = null;
                }
                current = next;
                continue;
            }

            checkStatus(code, text, where, endpoint);
            return text;
        }
        throw DnslogFault.of("重定向次数过多（超过 " + MAX_REDIRECTS + " 次）", where,
                "起点 " + url,
                "地址指向了一个反复跳转的页面（常见于登录页/统一认证），把「服务器地址」换成能直接返回 JSON 的 API 地址。");
    }

    private static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    /** 把 Location（可能是相对路径）补成绝对地址。 */
    private static String resolve(String base, String location) throws IOException {
        String loc = location.trim();
        try {
            return java.net.URI.create(base).resolve(loc).toString();
        } catch (IllegalArgumentException e) {
            throw DnslogFault.of("跳转地址无法解析", "DnslogClient.resolve()",
                    "Location: " + loc + "（基于 " + base + "）: " + e.getMessage(),
                    "服务端返回了非法 Location，改成直接写最终地址。");
        }
    }

    private HttpURLConnection open(String url, String method) throws IOException {
        java.net.URL u;
        try {
            u = java.net.URI.create(url).toURL();
        } catch (IllegalArgumentException e) {
            throw DnslogFault.of("服务器地址格式不对", "DnslogClient.open(" + method + ")",
                    e.getClass().getSimpleName() + ": " + e.getMessage(),
                    "地址要写成 http://host 或 https://host[:port]；协议可以省略（会自动补 http://），但不要带空格等非法字符。");
        }
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(8000);
        c.setReadTimeout(8000);
        c.setInstanceFollowRedirects(true);
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("User-Agent", "DNSlogEverywhere/1.0");
        if (!cfg.token.isBlank()) c.setRequestProperty("token", cfg.token);
        String auth = cfg.basicAuthValue();
        if (auth != null) c.setRequestProperty("Authorization", auth);
        return c;
    }

    /** 按状态码给出归因明确的报错。 */
    private void checkStatus(int code, String text, String where, String endpoint) throws IOException {
        if (code < 400) return;
        if (code == 401) {
            String advice = cfg.hasAuth()
                    ? "已经带上账号密码了，说明它不对：确认 Basic Auth 的用户名/密码；"
                            + "如果服务端不用 Basic Auth，则说明 token 无效或已过期，到控制台重新取一个。"
                    : "服务器要求认证：填写「账号/密码」（Basic Auth），或者确认 token 是否正确、是否已过期。";
            throw DnslogFault.http("服务端返回 401 未授权（token 无效，或需要 Basic Auth 账号密码）",
                    code, where, "HTTP 401 " + brief(text), advice, endpoint);
        }
        if (code == 403) {
            throw DnslogFault.http("服务端返回 403 禁止访问", code, where, "HTTP 403 " + brief(text),
                    "token/账号权限不足，或 WAF/反代按 UA、IP 拦截了请求。", endpoint);
        }
        if (code == 404) {
            throw DnslogFault.http("服务端返回 404 找不到接口", code, where, "HTTP 404 " + brief(text),
                    "「服务器地址」可能指错（写成了首页，或多了/少了路径），应填 DNSlog-GO 的根地址，插件自己拼 /api/…。",
                    endpoint);
        }
        if (code == 405) {
            throw DnslogFault.http("服务端返回 405 方法不允许", code, where, "HTTP 405 " + brief(text),
                    "反向代理可能只允许 GET/POST 其一，检查 nginx 的配置。", endpoint);
        }
        if (code == 429) {
            throw DnslogFault.http("服务端返回 429 请求过多（被限流）", code, where, "HTTP 429 " + brief(text),
                    "把「轮询间隔(秒)」调大，或确认没有别的地方在同时轮询。", endpoint);
        }
        if (code >= 500) {
            throw DnslogFault.http("服务端返回 " + code + "（服务端内部错误）", code, where,
                    "HTTP " + code + " " + brief(text),
                    "DNSlog-GO 自身或反向代理后面的后端出问题；看服务端日志，或稍后重试。", endpoint);
        }
        throw DnslogFault.http(code, where, "HTTP " + code + " " + brief(text),
                "确认地址与网络中间设备没有改写请求。", endpoint);
    }

    private static String slurp(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        try {
            in.close();
        } catch (IOException ignored) {
        }
        return bos.toString(StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------- JSON 工具

    private static Object parseJson(String resp, String where, String endpoint) throws IOException {
        if (resp == null || resp.isBlank()) {
            throw DnslogFault.http("返回内容为空（没有响应体）", 204, where, "响应体为空",
                    "服务端返回 204/空 body：确认接口路径正确、后端服务正常。", endpoint);
        }
        String t = resp.trim();
        if (!t.startsWith("{") && !t.startsWith("[")) {
            String kind;
            String advice;
            if (looksLikeHtml(t)) {
                kind = "返回的是 HTML 页面而不是 JSON（多半被跳到了登录页/跳转页）";
                advice = "把「服务器地址」直接写成最终地址：如果服务端强制 https，就写 https://…；"
                        + "如果前面还有统一认证/网关登录页，需要先拿能直连 API 的地址。";
            } else {
                kind = "返回的不是 JSON";
                advice = "确认「服务器地址」指向的是 DNSlog-GO 的 API（浏览器打开 <地址>/api/getDnsData 应返回 JSON）。";
            }
            throw DnslogFault.of(kind, where, brief(resp), advice);
        }
        try {
            return MiniJson.parse(t);
        } catch (RuntimeException ex) {
            throw DnslogFault.of("JSON 解析失败", where,
                    ex.getClass().getSimpleName() + ": " + ex.getMessage() + " | 响应片段: " + brief(resp),
                    "响应不是合法 JSON（可能被截断或被中间设备改写），把原始返回发出来即可适配。");
        }
    }

    private static boolean looksLikeHtml(String s) {
        String l = s.toLowerCase();
        return l.startsWith("<!doctype") || l.startsWith("<html") || l.contains("<head>") || l.contains("<body");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : null;
    }

    /** 按给定顺序取第一个存在的键，大小写不敏感。 */
    private static Object get(Map<String, Object> m, String... keys) {
        if (m == null) return null;
        for (String k : keys) {
            if (m.containsKey(k)) return m.get(k);
        }
        for (String k : keys) {
            for (Map.Entry<String, Object> e : m.entrySet()) {
                if (e.getKey() != null && e.getKey().equalsIgnoreCase(k)) return e.getValue();
            }
        }
        return null;
    }

    private static String str(Map<String, Object> m, String... keys) {
        Object v = get(m, keys);
        if (v == null) return null;
        if (v instanceof String) return (String) v;
        if (v instanceof Double) {
            double d = (Double) v;
            if (d == Math.rint(d) && !Double.isInfinite(d)) return String.valueOf((long) d);
            return String.valueOf(d);
        }
        return String.valueOf(v);
    }

    private static String brief(String s) {
        if (s == null) return "";
        s = s.replaceAll("\\s+", " ").trim();
        return s.length() > 160 ? s.substring(0, 160) + "..." : s;
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder();
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch));
                    else sb.append(ch);
            }
        }
        return sb.toString();
    }
}
