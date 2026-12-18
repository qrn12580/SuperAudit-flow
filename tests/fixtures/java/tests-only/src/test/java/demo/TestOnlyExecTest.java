package demo;

public class TestOnlyExecTest {
    public void testExec(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}

