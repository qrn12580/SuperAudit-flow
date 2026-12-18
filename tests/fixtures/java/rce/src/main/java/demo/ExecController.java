package demo;

public class ExecController {
    public void run(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}

