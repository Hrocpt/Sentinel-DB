import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

public class Client {
    static InputStream in;
    static OutputStream out;

    static String line() throws IOException {
        var b = new ByteArrayOutputStream();
        for (int c; (c = in.read()) != '\n'; ) {
            if (c < 0) throw new EOFException("mất kết nối");
            if (c != '\r') b.write(c);
        }
        return b.toString(StandardCharsets.UTF_8);
    }

    static String reply() throws IOException {
        String h = line();
        if (h.startsWith("$")) {
            int n = Integer.parseInt(h.substring(1));
            if (n < 0) return "(nil)";
            String s = new String(in.readNBytes(n), StandardCharsets.UTF_8);
            in.readNBytes(2);
            return s;
        }
        if (h.startsWith("*")) {
            var all = new java.util.ArrayList<String>();
            for (int i = Integer.parseInt(h.substring(1)); i > 0; i--) all.add(reply());
            return String.join("\n", all);
        }
        return h;
    }

    static String send(String... args) throws IOException {
        var b = new ByteArrayOutputStream();
        b.write(("*" + args.length + "\r\n").getBytes());
        for (String a : args) {
            byte[] v = a.getBytes(StandardCharsets.UTF_8);
            b.write(("$" + v.length + "\r\n").getBytes());
            b.write(v);
            b.write("\r\n".getBytes());
        }
        out.write(b.toByteArray());
        out.flush();
        return reply();
    }

    public static void main(String[] a) throws Exception {
        var store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null);
        try (var f = Files.newInputStream(Path.of(a[2]))) {
            store.setCertificateEntry("sentinel", CertificateFactory.getInstance("X.509").generateCertificate(f));
        }
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        var ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trust.getTrustManagers(), null);
        var sock = (SSLSocket) ctx.getSocketFactory().createSocket(a[0], Integer.parseInt(a[1]));
        var p = sock.getSSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS"); // kiểm tra tên máy trong chứng chỉ
        sock.setSSLParameters(p);
        in = new BufferedInputStream(sock.getInputStream());
        out = sock.getOutputStream();
        String r = send("AUTH", a[3], System.getenv("SENTINEL_LOGIN_PASSWORD"));
        if (!r.equals("+OK")) {
            System.err.println(r);
            System.exit(1);
        }
        var lines = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        var stdout = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        for (String l; (l = lines.readLine()) != null; )
            if (!l.isBlank()) stdout.println(send(l.trim().split("\\s+")));
    }
}
