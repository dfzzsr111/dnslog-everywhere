package dnslogeverywhere;

import burp.api.montoya.persistence.Preferences;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

/**
 * 插件配置，持久化在 Burp 的 Java 偏好存储里（重启不丢）。
 *
 * <p>非敏感项（地址、子域、注入头、开关）明文存；凭据项（token / Basic Auth 密码）默认
 * 经 {@link SecretCodec} 本机加密后再存，或按用户选择完全不落盘。另外提供
 * {@link #clearSaved()} 一次性抹掉本插件写过的所有偏好键。</p>
 */
public final class Config {

    private static final String K_SERVER = "dnslog.serverUrl";
    private static final String K_TOKEN = "dnslog.token";
    private static final String K_SUBDOMAIN = "dnslog.subdomain";
    private static final String K_HEADERS = "dnslog.headers";
    private static final String K_PARAMS = "dnslog.injectParams";
    private static final String K_INTERVAL = "dnslog.pollSeconds";
    private static final String K_SCOPE = "dnslog.scopeOnly";
    private static final String K_STATIC = "dnslog.skipStatic";
    private static final String K_USER = "dnslog.username";
    private static final String K_PASS = "dnslog.password";
    private static final String K_REMEMBER = "dnslog.rememberSecrets";

    /** 本插件所有偏好键共用的前缀，clearSaved() 靠它做兜底清理。 */
    private static final String KEY_PREFIX = "dnslog.";

    /** 清扫的安全上限：正常存储一轮就清完；异常实现最多扫这么多轮，避免死循环。 */
    private static final int CLEAR_PASSES = 64;

    /** 已知的字符串型键，clearSaved() 用来兜底。 */
    private static final String[] KNOWN_KEYS = {
            K_SERVER, K_TOKEN, K_SUBDOMAIN, K_HEADERS, K_USER, K_PASS, K_REMEMBER
    };

    public static final String DEFAULT_HEADERS =
            "X-Forwarded-For,X-Real-IP,X-Client-IP,X-Forwarded-Host,Referer,Origin,User-Agent";

    public volatile String serverUrl = "";
    public volatile String token = "";
    public volatile String subdomain = "";
    public volatile String headers = DEFAULT_HEADERS;
    public volatile boolean injectParams = false;
    public volatile int pollSeconds = 8;
    public volatile boolean scopeOnly = true;
    public volatile boolean skipStatic = true;

    /** 可选：DNSlog-GO 前置了 Basic Auth 时填写。 */
    public volatile String username = "";
    public volatile String password = "";

    /** 是否把 token / 密码保存到本地（保存时加密；关掉则只留内存）。 */
    public volatile boolean rememberSecrets = true;

    /** 总开关：暂停注入时不影响已记录的命中。 */
    public volatile boolean enabled = true;

    /** 启动时发现旧版明文凭据并已完成迁移（加密或清除），UI 用它提示一次。 */
    public volatile boolean legacyPlaintextMigrated = false;

    /** 保存的凭据解不开（换机器 / 换账号 / 密文损坏），需要用户重新填写。 */
    public volatile boolean secretsUnreadable = false;

    /** 加密保存失败时的错误信息（失败时宁可删键也不写明文）。 */
    public volatile String secretSaveError = "";

    private final Preferences prefs;

    public Config(Preferences prefs) {
        this.prefs = prefs;
        load();
    }

    // ------------------------------------------------------------------ load

    private void load() {
        String v;
        if ((v = prefs.getString(K_SERVER)) != null && !v.isBlank()) serverUrl = v.trim();
        if ((v = prefs.getString(K_SUBDOMAIN)) != null && !v.isBlank()) subdomain = v.trim();
        if ((v = prefs.getString(K_HEADERS)) != null && !v.isBlank()) headers = v.trim();
        if ((v = prefs.getString(K_USER)) != null && !v.isBlank()) username = v.trim();

        Boolean b;
        if ((b = prefs.getBoolean(K_PARAMS)) != null) injectParams = b;
        if ((b = prefs.getBoolean(K_SCOPE)) != null) scopeOnly = b;
        if ((b = prefs.getBoolean(K_STATIC)) != null) skipStatic = b;
        if ((b = prefs.getBoolean(K_REMEMBER)) != null) rememberSecrets = b;
        Integer i;
        if ((i = prefs.getInteger(K_INTERVAL)) != null && i >= 3) pollSeconds = i;

        token = readSecret(K_TOKEN, true);
        password = readSecret(K_PASS, false);

        if (legacyPlaintextMigrated) {
            // 旧版明文：已经在 readSecret 里删掉原键，这里按当前策略重新落盘（加密或彻底不存）。
            saveSecrets();
        }
    }

    /**
     * 读一个凭据键：密文就解密，明文就当作旧版本数据迁移掉（并立刻删除原键）。
     *
     * @param trim 是否去掉首尾空白（token 去，密码不动）
     */
    private String readSecret(String key, boolean trim) {
        String raw = prefs.getString(key);
        if (raw == null || raw.isBlank()) return "";

        if (SecretCodec.isProtected(raw)) {
            String plain = SecretCodec.unprotect(key, raw.trim());
            if (plain == null) {
                secretsUnreadable = true;
                prefs.deleteString(key);
                return "";
            }
            return trim ? plain.trim() : plain;
        }

        // 旧版本直接把明文写进偏好存储：先删掉，避免它继续躺在注册表里。
        legacyPlaintextMigrated = true;
        prefs.deleteString(key);
        return trim ? raw.trim() : raw;
    }

    // ------------------------------------------------------------------ save

    public void save() {
        extractUserInfo();
        prefs.setString(K_SERVER, serverUrl);
        prefs.setString(K_SUBDOMAIN, subdomain);
        prefs.setString(K_HEADERS, headers);
        prefs.setString(K_USER, username);
        prefs.setBoolean(K_PARAMS, injectParams);
        prefs.setInteger(K_INTERVAL, pollSeconds);
        prefs.setBoolean(K_SCOPE, scopeOnly);
        prefs.setBoolean(K_STATIC, skipStatic);
        prefs.setBoolean(K_REMEMBER, rememberSecrets);
        saveSecrets();
        legacyPlaintextMigrated = false;
    }

    private void saveSecrets() {
        secretSaveError = "";
        writeSecret(K_TOKEN, token);
        writeSecret(K_PASS, password);
    }

    /**
     * 写一个凭据键：用户关掉「记住」或值为空 → 删键；否则加密写入。
     * 加密失败的兜底是删键而不是写明文——宁可下次重填，也不留明文。
     */
    private void writeSecret(String key, String value) {
        if (!rememberSecrets || value == null || value.isEmpty()) {
            prefs.deleteString(key);
            return;
        }
        try {
            prefs.setString(key, SecretCodec.protect(key, value));
        } catch (GeneralSecurityException | RuntimeException ex) {
            prefs.deleteString(key);
            String msg = ex.getMessage();
            secretSaveError = ex.getClass().getSimpleName() + (msg == null ? "" : ": " + msg);
        }
    }

    // --------------------------------------------------------------- clearing

    /** 本插件当前在偏好存储里留下的键数量（用于对比清除前后的差异）。 */
    public int savedKeyCount() {
        return findOwnKeys().size();
    }

    /**
     * 删除本插件写进 Burp 偏好存储的所有键，并把内存里的配置恢复默认值。
     *
     * <p>删除是「多轮清扫」的：每轮按前缀扫一遍并删掉，然后重新枚举确认；
     * 只要还有残留就再来一轮（最多 {@code CLEAR_PASSES} 轮）。这样做是因为实测发现
     * 某些 Burp 版本的偏好存储在一轮里只会真正落盘一部分删除操作，
     * 单轮删除会留下若干键，表现成「点一次清一条」。</p>
     *
     * @return 清扫结束后仍然残留的键（空列表表示已清干净）
     */
    public List<String> clearSaved() {
        List<String> leftover = findOwnKeys();
        for (int pass = 0; pass < CLEAR_PASSES && !leftover.isEmpty(); pass++) {
            int before = leftover.size();
            deleteMatchingOnce();
            leftover = findOwnKeys();
            if (leftover.size() >= before) {
                // 这一轮一条都没删掉，再扫也不会有进展（例如某个键被实现层锁死）。
                break;
            }
        }
        resetToDefaults();
        return leftover;
    }

    /** 一轮删除：按前缀删掉所有已知类型的键，外加已知键的兜底删除。 */
    private void deleteMatchingOnce() {
        for (String key : safe(prefs.stringKeys())) {
            if (key != null && key.startsWith(KEY_PREFIX)) deleteQuietly(key, false);
        }
        for (String key : safe(prefs.booleanKeys())) {
            if (key != null && key.startsWith(KEY_PREFIX)) deleteQuietly(key, true);
        }
        for (String key : safe(prefs.integerKeys())) {
            if (key != null && key.startsWith(KEY_PREFIX)) deleteQuietly(key, false);
        }
        // 兜底：即使 keys() 因为平台实现拿不全，也要把已知键删干净。
        for (String key : KNOWN_KEYS) {
            deleteQuietly(key, false);
        }
        deleteQuietly(K_PARAMS, true);
        deleteQuietly(K_SCOPE, true);
        deleteQuietly(K_STATIC, true);
        deleteQuietly(K_INTERVAL, false);
    }

    /**
     * 删单个键，吞掉异常：某个键删失败不能影响其余键，否则就又回到
     * 「一次只清一条」的老毛病。同时把同名键的其它类型形态一并删掉。
     */
    private void deleteQuietly(String key, boolean asBoolean) {
        try {
            if (asBoolean) {
                prefs.deleteBoolean(key);
            } else {
                prefs.deleteString(key);
            }
        } catch (RuntimeException ignored) {
            // 继续删下一个
        }
        try {
            prefs.deleteInteger(key);
        } catch (RuntimeException ignored) {
        }
        try {
            prefs.deleteBoolean(key);
        } catch (RuntimeException ignored) {
        }
    }

    /**
     * 枚举当前偏好存储里所有以 {@code dnslog.} 开头的键。
     * 任何一次读取失败都当作「读不到」，返回已拿到的部分。
     */
    private List<String> findOwnKeys() {
        List<String> all = new ArrayList<>();
        all.addAll(safe(prefs.stringKeys()));
        all.addAll(safe(prefs.booleanKeys()));
        all.addAll(safe(prefs.integerKeys()));
        List<String> own = new ArrayList<>();
        for (String key : all) {
            if (key != null && key.startsWith(KEY_PREFIX) && !own.contains(key)) own.add(key);
        }
        return own;
    }

    /** 把可能为 null 的键集合变成可安全遍历的列表。 */
    private static List<String> safe(java.util.Set<String> keys) {
        return keys == null ? java.util.Collections.emptyList() : new ArrayList<>(keys);
    }

    /** 恢复出厂设置（只改内存，不写盘）。 */
    public void resetToDefaults() {
        serverUrl = "";
        token = "";
        subdomain = "";
        headers = DEFAULT_HEADERS;
        username = "";
        password = "";
        injectParams = false;
        pollSeconds = 8;
        scopeOnly = true;
        skipStatic = true;
        rememberSecrets = true;
        enabled = true;
        legacyPlaintextMigrated = false;
        secretsUnreadable = false;
        secretSaveError = "";
    }

    // ------------------------------------------------------------------ misc

    /** 是否配置了 Basic Auth 账号。 */
    public boolean hasAuth() {
        return username != null && !username.isBlank();
    }

    /** Base64(user:pass)，未配置账号时返回 null。 */
    public String basicAuthValue() {
        if (!hasAuth()) return null;
        String raw = username + ":" + (password == null ? "" : password);
        return "Basic " + java.util.Base64.getEncoder()
                .encodeToString(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /**
     * 允许把凭据直接写在地址里（http://user:pass@host:8000），保存时拆出来，
     * 避免用户名密码以明文形式留在 URL 里。
     */
    private void extractUserInfo() {
        String s = serverUrl == null ? "" : serverUrl.trim();
        int scheme = s.indexOf("://");
        if (scheme < 0) return;
        int authStart = scheme + 3;
        int at = s.indexOf('@', authStart);
        if (at < 0) return;
        int slash = s.indexOf('/', authStart);
        if (slash >= 0 && slash < at) return;
        String userInfo = s.substring(authStart, at);
        int colon = userInfo.indexOf(':');
        if (colon < 0) {
            username = userInfo;
            password = "";
        } else {
            username = userInfo.substring(0, colon);
            password = userInfo.substring(colon + 1);
        }
        serverUrl = s.substring(0, authStart) + s.substring(at + 1);
    }

    public List<String> headerNames() {
        List<String> out = new ArrayList<>();
        for (String s : headers.split(",")) {
            String h = s.trim();
            if (!h.isEmpty() && !out.contains(h)) out.add(h);
        }
        return out;
    }

    /** 拼接 API 用的根地址：去尾部斜杠；没写协议时补 http://（写错协议导致的报错比缺协议好懂）。 */
    public String baseUrl() {
        String s = serverUrl == null ? "" : serverUrl.trim();
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        if (!s.isEmpty() && s.indexOf("://") < 0) s = "http://" + s;
        return s;
    }

    public void updateFrom(Config other) {
        this.serverUrl = other.serverUrl;
        this.token = other.token;
        this.subdomain = other.subdomain;
        this.headers = other.headers;
        this.injectParams = other.injectParams;
        this.pollSeconds = other.pollSeconds;
        this.scopeOnly = other.scopeOnly;
        this.skipStatic = other.skipStatic;
        this.username = other.username;
        this.password = other.password;
        this.rememberSecrets = other.rememberSecrets;
        save();
    }
}
