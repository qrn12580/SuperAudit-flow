package demo;

import java.sql.Statement;

public class VulnerableController {
    public void search(String keyword, Statement statement) throws Exception {
        String sql = "select * from users where name = '" + keyword + "'";
        statement.executeQuery(sql);
    }
}

