// REL-COMPAT-012: a plain JVM with no proxy credentials configured (only the proxy host and
// port muzzle puts in JAVA_TOOL_OPTIONS) fetches an allowed URL with both JDK HTTP clients.
// Run as a single source file: `java PlainJava.java`. Exits 0 only if both get 200.
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class PlainJava {
    public static void main(String[] args) throws Exception {
        String url = args.length > 0 ? args[0] : "https://repo.maven.apache.org/maven2/";
        int a;
        try {
            HttpURLConnection c = (HttpURLConnection) URI.create(url).toURL().openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            a = c.getResponseCode();
        } catch (Exception e) {
            System.out.println("HttpURLConnection: " + e);
            a = -1;
        }
        System.out.println("HttpURLConnection: " + a);
        int b;
        try {
            HttpClient h = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
            HttpRequest r = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).build();
            b = h.send(r, HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (Exception e) {
            System.out.println("HttpClient: " + e);
            b = -1;
        }
        System.out.println("HttpClient: " + b);
        System.exit(a == 200 && b == 200 ? 0 : 1);
    }
}
