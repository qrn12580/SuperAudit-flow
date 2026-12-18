package demo;

import java.sql.PreparedStatement;

public class SafeController {
    public void search(String keyword, PreparedStatement statement) throws Exception {
        statement.setString(1, keyword);
        statement.executeQuery();
    }
}

