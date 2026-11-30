package dnslogeverywhere;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * 凭据（token / 密码）的本机加密盒：只依赖 JDK 自带的 JCE，零第三方依赖。
 *
 * <p>密文格式：{@code enc:v1:} + Base64(salt | iv | AES-GCM 密文)。
 * 密钥由「当前 Windows 用户 + 计算机名 + 固定胡椒」经 PBKDF2-HMAC-SHA256 派生，
 * 每条密文用自己的随机 salt 与 IV，AAD 绑定字段名（token 的密文不能拿去顶替密码）。</p>
 *
 * <p><b>安全边界（务必如实理解）</b>：这挡的是「注册表/配置文件被顺手看一眼、被截图、
 * 被导出备份上传」这类泄露；同一 Windows 账号下运行的恶意程序仍然可以复现派生过程把明文解出来。
 * 想彻底不落盘，请关掉 UI 里的「记住 token/密码」——那时凭据只存在内存里，退出即失。</p>
 */
public final class SecretCodec {

    /** 密文前缀，用来和旧版明文凭据区分。 */
    public static final String PREFIX = "enc:v1:";

    private static final int ITERATIONS = 120_000;
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int KEY_BITS = 256;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String PEPPER = "dnslog-everywhere/secret-box/v1";

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecretCodec() {
    }

    /** 这个值是不是本类加密出来的密文。 */
    public static boolean isProtected(String stored) {
        return stored != null && stored.startsWith(PREFIX);
    }

    /**
     * 加密一段凭据。
     *
     * @param purpose 字段用途（如偏好键名），作为 AAD 绑定，解错字段会直接失败
     * @param plain   明文，调用方保证非空
     */
    public static String protect(String purpose, String plain) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(salt), new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(purpose.getBytes(StandardCharsets.UTF_8));
        byte[] cipherText = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));

        byte[] blob = new byte[SALT_LEN + IV_LEN + cipherText.length];
        System.arraycopy(salt, 0, blob, 0, SALT_LEN);
        System.arraycopy(iv, 0, blob, SALT_LEN, IV_LEN);
        System.arraycopy(cipherText, 0, blob, SALT_LEN + IV_LEN, cipherText.length);
        return PREFIX + Base64.getEncoder().encodeToString(blob);
    }

    /**
     * 解密。格式不对、被篡改、换了电脑/账号、AAD 不匹配时一律返回 {@code null}，不抛异常。
     */
    public static String unprotect(String purpose, String stored) {
        if (!isProtected(stored)) return null;
        try {
            byte[] blob = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            if (blob.length < SALT_LEN + IV_LEN + (TAG_BITS / 8)) return null;

            byte[] salt = Arrays.copyOfRange(blob, 0, SALT_LEN);
            byte[] iv = Arrays.copyOfRange(blob, SALT_LEN, SALT_LEN + IV_LEN);
            byte[] cipherText = Arrays.copyOfRange(blob, SALT_LEN + IV_LEN, blob.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(salt), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(purpose.getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(cipherText), StandardCharsets.UTF_8);
        } catch (RuntimeException | GeneralSecurityException ex) {
            return null;
        }
    }

    private static SecretKeySpec deriveKey(byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(binding().toCharArray(), salt, ITERATIONS, KEY_BITS);
        try {
            byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            return new SecretKeySpec(key, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    /** 机器/账号绑定串。换机器、换 Windows 用户、换操作系统都会让旧密文解不开。 */
    private static String binding() {
        return System.getProperty("user.name", "?") + "|"
                + System.getenv("COMPUTERNAME") + "|"
                + System.getProperty("os.name", "?") + "|"
                + PEPPER;
    }
}
