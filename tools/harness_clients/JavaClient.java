// Capture-harness driver for java.net.http.HttpClient, default client, default settings.
//
// Usage: java JavaClient.java URL OUTDIR N
// Writes each response body to OUTDIR/<i>.json and prints
// {"version": ..., "runtime": ...} on stdout.
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;

public class JavaClient {
    public static void main(String[] args) throws Exception {
        String url = args[0];
        Path outdir = Path.of(args[1]);
        int n = Integer.parseInt(args[2]);
        HttpClient client = HttpClient.newHttpClient();
        for (int i = 1; i <= n; i++) {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url)).GET().build();
            HttpResponse<byte[]> res = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
            Files.write(outdir.resolve(i + ".json"), res.body());
        }
        String v = System.getProperty("java.version");
        System.out.println("{\"version\":\"" + v + "\",\"runtime\":\"Java " + v + "\"}");
    }
}
