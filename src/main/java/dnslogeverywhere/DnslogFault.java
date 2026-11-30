package dnslogeverywhere;

import java.io.IOException;
import java.net.ConnectException;
import java.net.MalformedURLException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;

import javax.net.ssl.SSLException;

/**
 * 带「归因 + 报错源码 + 处理建议」的异常。
 *
 * <p>插件面向的是不一定会读 Java 异常的人，所以把 IOException 改写成四段式：
 * <ol>
 *   <li><b>归因</b>：一句话说清是域名解析、TCP、TLS、HTTP 状态码还是返回格式的问题；</li>
 *   <li><b>报错源码</b>：抛出点（类.方法）与请求行（方法 + URL），方便贴日志排查；</li>
 *   <li><b>原始报错</b>：JDK / 服务端给出的原话，不做删改；</li>
 *   <li><b>处理建议</b>：按归因给出的下一步动作。</li>
 * </ol>
 *
 * <p>{@link #getMessage()} 返回的是单行摘要，状态栏可以直接用；{@link #render()}
 * 返回多行文本，给弹窗用。</p>
 */
public final class DnslogFault extends IOException {

    private static final long serialVersionUID = 1L;

    /** 没有 HTTP 状态码时的占位值。 */
    public static final int NO_HTTP_CODE = -1;

    /** 归因：这类错的简短标题，例如「域名解析失败」。 */
    public final String kind;
    /** 报错源码：抛出位置，例如 DnslogClient.verifyToken()。 */
    public final String where;
    /** 原始报错：JDK 异常文本或 HTTP 响应体的摘要。 */
    public final String detail;
    /** 处理建议。 */
    public final String advice;
    /** HTTP 状态码，没有则为 {@link #NO_HTTP_CODE}。 */
    public final int httpCode;
    /** 出错的请求行，例如 POST https://host/api/verifyToken。 */
    public final String endpoint;

    private DnslogFault(String kind, String where, String detail, String advice,
                        int httpCode, String endpoint) {
        super(kind + (detail == null || detail.isBlank() ? "" : "：" + oneLine(detail)));
        this.kind = kind == null ? "未知错误" : kind;
        this.where = where == null ? "" : where;
        this.detail = detail == null ? "" : detail;
        this.advice = advice == null ? "" : advice;
        this.httpCode = httpCode;
        this.endpoint = endpoint == null ? "" : endpoint;
    }

    /** 直接构造。 */
    public static DnslogFault of(String kind, String where, String detail, String advice) {
        return new DnslogFault(kind, where, detail, advice, NO_HTTP_CODE, "");
    }

    /** 带 HTTP 状态码与请求行（归因用默认的「服务端返回 HTTP xxx」）。 */
    public static DnslogFault http(int code, String where, String detail, String advice, String endpoint) {
        return new DnslogFault("服务端返回 HTTP " + code, where, detail, advice, code, endpoint);
    }

    /** 带 HTTP 状态码与请求行。 */
    public static DnslogFault http(String kind, int code, String where, String detail,
                                   String advice, String endpoint) {
        return new DnslogFault(kind, where, detail, advice, code, endpoint);
    }

    /** 把底层网络异常翻译成归因明确的报错。 */
    public static DnslogFault net(IOException e, String where, String endpoint) {
        if (e instanceof DnslogFault) return (DnslogFault) e;  // 已经是归因过的，别再包一层
        String d = describe(e);
        if (e instanceof UnknownHostException) {
            return new DnslogFault("域名解析失败（DNS 查不到这个主机）", where, d,
                    "检查「服务器地址」有没有写错；本机能否解析该域名（nslookup 域名）；"
                            + "如果服务器在内网，确认已连上内网/VPN。", NO_HTTP_CODE, endpoint);
        }
        if (e instanceof SocketTimeoutException) {
            return new DnslogFault("连接超时（对方在规定时间内没有响应）", where, d,
                    "确认服务器在跑、端口可达；如果本机必须走代理才能出网，插件用的是 Java 原生网络栈，"
                            + "需要给 Burp 所在的 Java 进程配代理（-Dhttps.proxyHost 等），"
                            + "或直接换成能直连的地址。", NO_HTTP_CODE, endpoint);
        }
        if (e instanceof ConnectException) {
            boolean refused = d.toLowerCase().contains("refused") || d.contains("10061");
            if (refused) {
                return new DnslogFault("TCP 连接被拒绝（端口没开，或地址其实指向本机）", where, d,
                        "最常见的原因是「服务器地址」填成了只用来回连的泛解析域名（它只解析到 127.0.0.1，"
                                + "不提供 HTTP 服务）——请换成 DNSlog-GO 控制面板所在的地址，例如 https://log.example.com；"
                                + "其次确认端口是否正确、服务是否已启动。", NO_HTTP_CODE, endpoint);
            }
            return new DnslogFault("无法建立 TCP 连接", where, d,
                    "确认地址与端口、服务器是否在监听、中间是否有防火墙拦截。", NO_HTTP_CODE, endpoint);
        }
        if (e instanceof NoRouteToHostException) {
            return new DnslogFault("网络不可达（路由到不了目标主机）", where, d,
                    "检查本机网络、VPN/代理设置，或被防火墙直接丢弃。", NO_HTTP_CODE, endpoint);
        }
        if (e instanceof SSLException) {
            return new DnslogFault("TLS 握手失败（证书不被信任或协议不匹配）", where, d,
                    "如果是自签证书/证书过期，换成受信任的证书；也可以先用 http:// 测通再换 https；"
                            + "若服务端强制 http→https 跳转，直接把地址写成 https:// 开头。", NO_HTTP_CODE, endpoint);
        }
        if (e instanceof MalformedURLException || d.contains("no protocol")) {
            return new DnslogFault("服务器地址格式不对", where, d,
                    "地址要写成 http://host 或 https://host[:port]，不要只写域名，也不要带空格。",
                    NO_HTTP_CODE, endpoint);
        }
        return new DnslogFault("网络请求失败（" + e.getClass().getSimpleName() + "）", where, d,
                "先确认地址可访问（浏览器能打开 API 路径），再重试。", NO_HTTP_CODE, endpoint);
    }

    /** 多行展示：弹窗用。 */
    public String render() {
        StringBuilder sb = new StringBuilder();
        sb.append("连接失败：").append(kind);
        sb.append("\n\n· 归因：").append(kind);
        if (!where.isEmpty()) sb.append("\n· 报错源码：").append(where);
        if (!endpoint.isEmpty()) sb.append("\n· 请求：").append(endpoint);
        if (!detail.isEmpty()) sb.append("\n· 原始报错：").append(detail);
        if (!advice.isEmpty()) sb.append("\n· 处理建议：").append(advice);
        return sb.toString();
    }

    /** 一行摘要：状态栏 / 日志用。 */
    public String summary() {
        StringBuilder sb = new StringBuilder(kind);
        if (!detail.isEmpty()) sb.append("（").append(oneLine(detail)).append("）");
        if (!where.isEmpty()) sb.append(" @ ").append(where);
        return sb.toString();
    }

    /** 供日志：把多行压成一行。 */
    public String logLine() {
        return render().replace("\r", "").replace("\n", " ");
    }

    /** 原始异常文本（含 cause 链的最里层信息）。 */
    public static String describe(Throwable t) {
        if (t == null) return "";
        StringBuilder sb = new StringBuilder();
        Throwable cur = t;
        int guard = 0;
        while (cur != null && guard++ < 4) {
            String m = cur.getMessage();
            String line = m == null || m.isBlank()
                    ? cur.getClass().getName()
                    : cur.getClass().getName() + ": " + m;
            if (sb.indexOf(line) < 0) {
                if (sb.length() > 0) sb.append(" <- ");
                sb.append(line);
            }
            cur = cur.getCause();
        }
        return sb.toString();
    }

    private static String oneLine(String s) {
        String t = s.replaceAll("\\s+", " ").trim();
        return t.length() > 300 ? t.substring(0, 300) + "…" : t;
    }
}
