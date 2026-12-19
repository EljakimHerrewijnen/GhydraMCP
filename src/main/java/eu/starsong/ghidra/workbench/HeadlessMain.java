package eu.starsong.ghidra.workbench;

import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.backend.GhydraBackend;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;

/** Long-lived headless service. No repository or ProgramManager is needed for readiness. */
public final class HeadlessMain {
    public static void run(GhidraApplicationLayout layout,String[] args) throws Exception {
        System.setProperty("java.awt.headless","true");
        Map<String,String> options=new HashMap<>();
        Set<String> known=Set.of("--state-dir","--token-file","--port","--bind","--generation","--max-cpu","--allow-local-projects");
        for(int i=0;i<args.length;i++) {
            if(!known.contains(args[i])) throw new IllegalArgumentException("Unknown option: "+args[i]);
            if(args[i].equals("--allow-local-projects")) options.put(args[i],"true");
            else { if(i+1==args.length) throw new IllegalArgumentException("Missing option value"); options.put(args[i],args[++i]); }
        }
        if(!options.containsKey("--state-dir") || !options.containsKey("--token-file")) throw new IllegalArgumentException("--state-dir and --token-file are required");
        if(!Application.isInitialized()) Application.initializeApplication(layout,new HeadlessGhidraApplicationConfiguration());
        WorkbenchRuntime runtime=new WorkbenchRuntime(Path.of(options.get("--state-dir")),Path.of(options.get("--token-file")),options.containsKey("--allow-local-projects"));
        if(options.containsKey("--generation")) runtime.generation=UUID.fromString(options.get("--generation")).toString();
        HttpServer server=HttpServer.create(new InetSocketAddress(options.getOrDefault("--bind","127.0.0.1"),Integer.parseInt(options.getOrDefault("--port","8192"))),32);
        int threads=Math.max(1,Math.min(32,Integer.parseInt(options.getOrDefault("--max-cpu","2"))));
        ExecutorService workers=Executors.newFixedThreadPool(threads);
        server.setExecutor(workers);
        GhydraBackend backend=new GhydraBackend(runtime,server.getAddress().getPort());
        backend.register(server);
        Runtime.getRuntime().addShutdownHook(new Thread(()->{
            server.stop(1); workers.shutdown();
            try {
                boolean analysisStopped=eu.starsong.ghidra.util.ApiAnalysis.cancelAndAwait(10);
                if(analysisStopped && workers.awaitTermination(5,TimeUnit.SECONDS)) backend.close();
                else System.err.println("GhydraMCP shutdown did not drain; native project handles retained for explicit recovery");
            } catch(InterruptedException ignored) { Thread.currentThread().interrupt(); }
        },"GhydraMCP-shutdown"));
        server.start();
        System.out.println("GhydraMCP headless ready on "+server.getAddress()+" generation="+runtime.generation);
        new CountDownLatch(1).await();
    }
}
