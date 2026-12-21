// Test cases for .semgrep/java-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.
import java.io.ObjectInputStream;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.Statement;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import javax.xml.parsers.DocumentBuilderFactory;

class Cases {
    void commands(String name) throws Exception {
        // ruleid: java-command-built-from-strings
        Runtime.getRuntime().exec("tar czf backup.tgz " + name);
        // ruleid: java-command-built-from-strings
        new ProcessBuilder("sh", "-c", "ls " + name).start();
        // ok: java-command-built-from-strings
        Runtime.getRuntime().exec(new String[] {"tar", "czf", "backup.tgz", name});
        // ok: java-command-built-from-strings
        new ProcessBuilder("sh", "-c", "uptime").start();
    }

    void queries(Connection conn, Statement stmt, String id) throws Exception {
        // ruleid: java-sql-built-from-strings
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        // ruleid: java-sql-built-from-strings
        conn.prepareStatement(String.format("DELETE FROM orders WHERE id = '%s'", id));
        // ok: java-sql-built-from-strings
        conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        // ok: java-sql-built-from-strings
        stmt.executeQuery("SELECT COUNT(*) FROM users");
    }

    Object read(ObjectInputStream in) throws Exception {
        // ruleid: java-unsafe-deserialization
        return in.readObject();
    }

    Object readFiltered(ObjectInputStream in) throws Exception {
        in.setObjectInputFilter(info -> java.io.ObjectInputFilter.Status.REJECTED);
        // ok: java-unsafe-deserialization
        return in.readObject();
    }

    void xml() throws Exception {
        // ruleid: java-xml-external-entities
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder();
    }

    void xmlSafe() throws Exception {
        // ok: java-xml-external-entities
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.newDocumentBuilder();
    }

    X509TrustManager trustAll() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            // ruleid: java-tls-trust-all
            public void checkServerTrusted(X509Certificate[] c, String a) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
    }

    // ruleid: java-tls-trust-all
    HostnameVerifier anyHost = (String h, SSLSession s) -> true;
}
