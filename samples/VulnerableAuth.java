import java.sql.Connection;
import java.sql.Statement;

public class VulnerableAuth {
    private static final String dbPassword = "ProdDbPassword#99";

    public void checkUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE username = '" + username + "'");
    }

    public void runDiagnostic(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
