package eu.starsong.ghidra.workbench;

import com.google.gson.JsonObject;
import ghidra.framework.client.*;
import ghidra.framework.model.*;
import ghidra.framework.project.DefaultProjectManager;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Credentials are scoped to explicit authentication; disconnected operations never prompt or replay. */
final class RepositoryConnections implements AutoCloseable {
    private static final Object AUTH_LOCK=new Object();
    private record Connection(String id,String host,int port,String user,RepositoryServerAdapter server) {
        Map<String,Object> describe() {return Map.of("id",id,"host",host,"port",port,"username",user,"connected",server.isConnected());}
    }
    private static final class Manager extends DefaultProjectManager {Manager(){super();}}
    private final Path state;
    private final java.util.function.Supplier<Project> guiProject;
    private final Map<String,Connection> connections=new LinkedHashMap<>();
    private final Map<String,Project> projects=new LinkedHashMap<>();
    RepositoryConnections(Path state){this(state,null);}
    RepositoryConnections(Path state,java.util.function.Supplier<Project> guiProject){this.state=state;this.guiProject=guiProject;}
    synchronized Object connect(JsonObject body) throws Exception {
        String id=body.has("id")?body.get("id").getAsString():UUID.randomUUID().toString();
        String host=WorkbenchRuntime.required(body,"host").strip();
        String user=WorkbenchRuntime.required(body,"username");
        int port=body.has("port")?body.get("port").getAsInt():13100;
        if(port<1 || port>65533 || host.contains("/") || host.contains(" ")) throw new WorkbenchRuntime.Failure(400,"INVALID_SERVER","Invalid host or port");
        Connection existing=connections.get(id);
        if(existing!=null && (!existing.host.equals(host) || existing.port!=port || !existing.user.equals(user))) throw new WorkbenchRuntime.Failure(409,"CONNECTION_CONFLICT","Connection identity is immutable");
        for(Connection connection:connections.values()) if(connection.host.equals(host) && connection.port==port && !connection.user.equals(user)) throw new WorkbenchRuntime.Failure(409,"SERVER_IDENTITY_CONFLICT","This runtime already connects to this server as another user");
        RepositoryServerAdapter server;
        if(guiProject!=null) {
            var project=guiProject.get();var repository=project==null?null:project.getProjectData().getRepository();
            if(repository==null)throw new WorkbenchRuntime.Failure(409,"GUI_REPOSITORY_REQUIRED","GUI tool must already have the requested shared project open");
            server=repository.getServer();var info=server.getServerInfo();
            if(info==null || !info.getServerName().equals(host) || info.getPortNumber()!=port || !user.equals(server.getUser()))throw new WorkbenchRuntime.Failure(409,"GUI_BINDING_MISMATCH","Requested server and user do not match the GUI project's native repository");
            if(!server.isConnected())throw new WorkbenchRuntime.Failure(409,"SERVER_DISCONNECTED","Reconnect this GUI project in Ghidra before binding");
            Connection connection=new Connection(id,host,port,user,server);connections.put(id,connection);return connection.describe();
        }
        String password=WorkbenchRuntime.required(body,"password");
        synchronized(AUTH_LOCK) {
            ClientAuthenticator previous=ClientUtil.getClientAuthenticator();
            try {
                ClientUtil.setClientAuthenticator(new PasswordClientAuthenticator(user,password));
                server=ClientUtil.getRepositoryServer(host,port,true);
                if(!server.isConnected() || !user.equals(server.getUser())) throw new WorkbenchRuntime.Failure(401,"REPOSITORY_AUTH_FAILED","Server authentication failed");
                server.getRepositoryNames();
            } finally { ClientUtil.setClientAuthenticator(previous); }
        }
        Connection connection=new Connection(id,host,port,user,server);connections.put(id,connection);return connection.describe();
    }
    synchronized Object list(){return connections.values().stream().map(Connection::describe).toList();}
    synchronized Object repositories(String id) throws Exception {return Arrays.asList(get(id).server.getRepositoryNames());}
    private Connection get(String id){Connection c=connections.get(id);if(c==null)throw new WorkbenchRuntime.Failure(404,"CONNECTION_NOT_FOUND","Connection is not configured");return c;}
    synchronized Project project(String id,String repository) throws Exception {
        Connection connection=get(id);
        if(guiProject!=null) {
            Project project=guiProject.get();var adapter=project==null?null:project.getProjectData().getRepository();
            if(adapter==null || adapter.getServer()!=connection.server || !adapter.getName().equals(repository))throw new WorkbenchRuntime.Failure(409,"GUI_BINDING_MISMATCH","Requested repository is not the existing GUI project");
            return project;
        }
        if(!connection.server.isConnected())throw new WorkbenchRuntime.Failure(409,"SERVER_DISCONNECTED","Reconnect explicitly before opening a context");
        if(!Arrays.asList(connection.server.getRepositoryNames()).contains(repository))throw new WorkbenchRuntime.Failure(404,"REPOSITORY_NOT_FOUND","Repository is unavailable");
        String key=hash(connection.host+":"+connection.port+":"+connection.user+":"+repository);
        Project project=projects.get(key);if(project!=null)return project;
        Path directory=state.resolve("projects");Files.createDirectories(directory);
        ProjectLocator locator=new ProjectLocator(directory.toString(),"repository-"+key);
        Manager manager=new Manager();
        if(locator.exists())project=manager.openProject(locator,false,false);
        else {RepositoryAdapter adapter=connection.server.getRepository(repository);adapter.connect();project=manager.createProject(locator,adapter,false);}
        if(project==null)throw new IllegalStateException("Project could not be opened");
        projects.put(key,project);return project;
    }
    static String hash(String text) throws Exception {return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));}
    @Override public synchronized void close(){for(Project project:projects.values())project.close();projects.clear();}
}
