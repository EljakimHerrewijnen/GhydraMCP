package eu.starsong.ghidra.workbench;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import eu.starsong.ghidra.util.*;
import ghidra.base.project.GhidraProject;
import ghidra.framework.model.*;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/** Runtime-owned program consumers and immutable request targets; never selects a GUI tab. */
public final class WorkbenchRuntime implements AutoCloseable {
    public static final class Context {
        public final String id = UUID.randomUUID().toString();
        public final Project project;
        public volatile Program program;
        public final DomainFile file;
        final String binding;
        public final boolean write, allowGuiEdits;
        Object consumer;
        int snapshotVersion;
        long snapshotModificationNumber;
        final ReentrantLock lock;
        Context(Project project, Program program, Object consumer, ReentrantLock lock, boolean write, boolean allowGuiEdits, String binding) {
            this.project = project; this.program = program; this.consumer = consumer;
            this.file=program==null?null:project.getProjectData().getFile(program.getDomainFile().getPathname()); this.binding=binding;
            this.snapshotVersion=program==null?0:program.getDomainFile().getVersion(); this.snapshotModificationNumber=program==null?0:program.getModificationNumber();
            this.lock = lock; this.write = write; this.allowGuiEdits = allowGuiEdits;
        }
    }
    public static final class Failure extends RuntimeException {
        public final int status; public final String code;
        public Failure(int status, String code, String message) { super(message); this.status=status; this.code=code; }
    }
    private static final Set<String> READ_ROOTS = Set.of("functions", "variables", "classes", "segments", "symbols", "namespaces", "datatypes", "data", "strings", "structs", "memory", "xrefs");
    private final PluginTool tool;
    private final Path state;
    private final byte[] token;
    private final String instanceId;
    public String generation = UUID.randomUUID().toString();
    private final Map<String,Context> contexts = new ConcurrentHashMap<>();
    private final Map<String,GhidraProject> projects = new HashMap<>();
    private final Map<String,ReentrantLock> locks = new HashMap<>();
    private final boolean allowLocalProjects;
    private final RepositoryConnections connections;
    private final WorkbenchVersionControl vcs;
    private final Map<String,Context> callerContexts=new HashMap<>();
    private final long started = System.currentTimeMillis();

    public WorkbenchRuntime(PluginTool tool) {
        this.tool=tool; state=ghidra.framework.Application.getUserSettingsDirectory().toPath().resolve("GhydraMCP/workbench"); token=null; allowLocalProjects=false;
        instanceId="gui-" + ProcessHandle.current().pid()+"-"+Integer.toHexString(System.identityHashCode(tool));
        connections=new RepositoryConnections(state,tool::getProject); vcs=new WorkbenchVersionControl(state);
    }
    public WorkbenchRuntime(Path state, Path tokenFile, boolean allowLocalProjects) throws IOException {
        tool=null; this.state=state.toAbsolutePath().normalize(); this.allowLocalProjects=allowLocalProjects;
        Files.createDirectories(this.state);
        connections=new RepositoryConnections(this.state); vcs=new WorkbenchVersionControl(this.state);
        if (!Files.isRegularFile(tokenFile) || Files.isSymbolicLink(tokenFile)) throw new IOException("Token file must be a regular file");
        var perms=Files.getPosixFilePermissions(tokenFile);
        if (perms.stream().anyMatch(p -> p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_"))) throw new IOException("Token file permissions must be 0600 or stricter");
        token=Files.readString(tokenFile).strip().getBytes(StandardCharsets.UTF_8);
        if(token.length<32) throw new IOException("Token must contain at least 32 bytes");
        Path identity=this.state.resolve("instance-id");
        if(!Files.exists(identity)) Files.writeString(identity, UUID.randomUUID().toString(), StandardOpenOption.CREATE_NEW);
        instanceId=UUID.fromString(Files.readString(identity).strip()).toString();
    }
    public boolean headless() { return tool==null; }
    public Map<String,Object> status() {
        return Map.of("contractVersion",1,"instanceId",instanceId,"generation",generation,"mode",headless()?"headless":"gui",
            "pid",ProcessHandle.current().pid(),"startedAt",started,"contextCount",contexts.size(),"capabilities",Map.of("explicitContexts",true,"snapshotRefresh",true,"contextRelease",true,"repositories",true,"versionControl",true,"localProjects",allowLocalProjects,"legacyRequests",!headless()));
    }
    public void authorize(HttpExchange exchange) {
        String path=exchange.getRequestURI().getPath();
        if(path.equals("/workbench/status") && exchange.getRequestMethod().equals("GET")) return;
        if(token!=null) {
            String bearer=exchange.getRequestHeaders().getFirst("Authorization");
            byte[] actual=(bearer!=null && bearer.startsWith("Bearer ") ? bearer.substring(7):"").getBytes(StandardCharsets.UTF_8);
            if(!MessageDigest.isEqual(token,actual)) throw new Failure(401,"AUTH_REQUIRED","Valid bearer token required");
        }
        String supplied=exchange.getRequestHeaders().getFirst("X-Ghydra-Generation");
        String id=exchange.getRequestHeaders().getFirst("X-Ghydra-Context");
        boolean explicit=headless() || path.startsWith("/workbench/") || id!=null || supplied!=null;
        if(!explicit) return;
        if(!generation.equals(supplied)) throw new Failure(409,"STALE_GENERATION","Refresh runtime identity and bind a new context");
        if(path.startsWith("/workbench/")) return;
        Context context=contexts.get(id==null?"":id);
        if(context==null) throw new Failure(409,"CONTEXT_REQUIRED","A valid explicit context is required");
        boolean mutation=!exchange.getRequestMethod().equals("GET");
        String root=path.split("/",3).length>1?path.split("/",3)[1]:"";
        if(!READ_ROOTS.contains(root) && !path.equals("/analysis/status") && !path.equals("/project/files") && !path.equals("/project") && !path.equals("/program") && !path.equals("/analysis/run")) throw new Failure(403,"CONTEXT_ROUTE_UNSUPPORTED","Route is not supported in explicit context mode");
        if(mutation && (path.equals("/program") || path.equals("/project") || path.equals("/project/files")))throw new Failure(403,"CONTEXT_ROUTE_UNSUPPORTED","Project and program selection are immutable");
        if(context.program==null && !path.equals("/project/files") && !path.equals("/project")) throw new Failure(409,"PROGRAM_REQUIRED","This context has no program");
        acquire(context);
        if(mutation) vcs.requireWritable(context);
    }
    private void acquire(Context context) {
        if(!context.lock.tryLock())throw new Failure(409,"CONTEXT_BUSY","Program is busy");
        if(contexts.get(context.id)!=context) {
            context.lock.unlock();
            throw new Failure(409,"CONTEXT_REQUIRED","Context has been released");
        }
        RequestContext.enter(context);
    }
    private synchronized void releaseContext(Context context) {
        Program program=context.program;
        if(program!=null) {
            if(ApiAnalysis.isRunning(program) || ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program).isAnalyzing() || program.getCurrentTransactionInfo()!=null || program.isLocked())throw new Failure(409,"PROGRAM_BUSY","Analysis or a program transaction is active");
            if(program.isChanged())throw new Failure(409,"UNSAVED_PROGRAM","Save changes before releasing this context");
            program.release(context.consumer);
        }
        vcs.release(context);
        contexts.remove(context.id,context);
        callerContexts.values().removeIf(value->value==context);
    }
    public void releaseRequest() {
        Context context=RequestContext.current();
        RequestContext.clear();
        if(context!=null) context.lock.unlock();
    }
    public void register(HttpServer server, int port) {
        server.createContext("/workbench/", exchange -> {
            try {
                String path=exchange.getRequestURI().getPath(); String method=exchange.getRequestMethod();
                Object result;
                if(path.matches("/workbench/contexts/[^/]+") && method.equals("DELETE")) {
                    Context context=contexts.get(path.split("/")[3]);
                    if(context==null)throw new Failure(409,"CONTEXT_REQUIRED","Unknown context");
                    acquire(context);releaseContext(context);
                    reply(exchange,port,Map.of("contextId",context.id,"released",true,"checkoutPreserved",true));return;
                }
                if(path.matches("/workbench/contexts/[^/]+/refresh") && method.equals("POST")) {
                    Context context=contexts.get(path.split("/")[3]);
                    if(context==null)throw new Failure(409,"CONTEXT_REQUIRED","Unknown context");
                    acquire(context);refresh(context);reply(exchange,port,describe(context));return;
                }
                if(path.equals("/workbench/connections") && connections!=null && method.equals("POST")) {reply(exchange,port,connections.connect(body(exchange)));return;}
                if(path.equals("/workbench/connections") && connections!=null && method.equals("GET")) {reply(exchange,port,connections.list());return;}
                if(path.matches("/workbench/connections/[^/]+/repositories") && connections!=null && method.equals("GET")) {reply(exchange,port,connections.repositories(path.split("/")[3]));return;}
                if(Set.of("/workbench/checkout","/workbench/save","/workbench/review","/workbench/checkin").contains(path) && method.equals("POST")) {
                    JsonObject body=body(exchange);Context context=contexts.get(required(body,"contextId"));
                    if(context==null)throw new Failure(409,"CONTEXT_REQUIRED","Unknown context");
                    acquire(context);
                    if(path.endsWith("/checkin") && !"checkin".equals(exchange.getRequestHeaders().getFirst("X-Ghydra-User-Action")))throw new Failure(403,"USER_ACTION_REQUIRED","Check-in requires an explicit user action");
                    result=vcs.execute(path.substring("/workbench/".length()),context,body);reply(exchange,port,result);return;
                }
                if(path.equals("/workbench/status") && method.equals("GET")) result=status();
                else if(path.equals("/workbench/contexts") && method.equals("GET")) result=contexts.values().stream().map(this::describe).toList();
                else if(path.equals("/workbench/contexts") && method.equals("POST")) {
                    result=describe(open(body(exchange)));
                } else throw new Failure(404,"ENDPOINT_NOT_FOUND","Unknown workbench endpoint");
                reply(exchange,port,result);
            } catch(Failure failure) { HttpUtil.sendErrorResponse(exchange,failure.status,failure.getMessage(),failure.code,port); }
              catch(Exception failure) { HttpUtil.sendErrorResponse(exchange,400,"Unable to create or read context: "+failure.getClass().getSimpleName(),"CONTEXT_ERROR",port); }
        });
    }
    private static JsonObject body(HttpExchange exchange) throws IOException {
        byte[] body=exchange.getRequestBody().readNBytes(65537);
        if(body.length>65536)throw new Failure(413,"BODY_TOO_LARGE","Request body exceeds limit");
        return JsonParser.parseString(new String(body,StandardCharsets.UTF_8)).getAsJsonObject();
    }
    private static void reply(HttpExchange exchange,int port,Object result) throws IOException {
        HttpUtil.sendJsonResponse(exchange,new eu.starsong.ghidra.api.ResponseBuilder(exchange,port).success(true).result(result).build(),200,port);
    }
    public synchronized Context open(JsonObject request) throws Exception {
        String binding=request.toString(); String callerId=request.has("id")?required(request,"id"):null;
        if(callerId!=null && callerContexts.containsKey(callerId)) {
            Context existing=callerContexts.get(callerId);
            if(!JsonParser.parseString(existing.binding).equals(request))throw new Failure(409,"CONTEXT_CONFLICT","Context identity is immutable");
            return existing;
        }
        boolean write=request.has("write") && request.get("write").getAsBoolean();
        boolean guiEdits=request.has("allowGuiEdits") && request.get("allowGuiEdits").getAsBoolean();
        Project project;
        if(tool!=null) {
            if(request.has("projectPath")) throw new Failure(403,"LOCAL_PROJECT_FORBIDDEN","GUI contexts use the existing tool project");
            project=request.has("connectionId")?connections.project(required(request,"connectionId"),required(request,"repository")):tool.getProject();
            if(request.has("repository") && !request.has("connectionId"))throw new Failure(400,"CONNECTION_REQUIRED","Repository binding requires a connection");
            if(project==null) throw new Failure(409,"PROJECT_REQUIRED","GUI tool has no project");
        } else if(request.has("connectionId")) {
            project=connections.project(required(request,"connectionId"),required(request,"repository"));
        } else {
            if(!allowLocalProjects) throw new Failure(403,"LOCAL_PROJECT_FORBIDDEN","Local projects require operator launcher permission");
            Path path=Path.of(required(request,"projectPath")).toRealPath();
            String name=required(request,"projectName");
            if(!name.matches("[A-Za-z0-9_. -]+") || name.equals(".") || name.equals("..")) throw new Failure(400,"INVALID_PROJECT","Invalid project name");
            String key=path.resolve(name).toString();
            GhidraProject opened=projects.get(key);
            if(opened==null) { opened=GhidraProject.openProject(path.toString(),name,true); projects.put(key,opened); }
            project=opened.getProject();
        }
        String programPath=request.has("programPath")?request.get("programPath").getAsString():null;
        Program program=null; Object consumer=new Object();
        if(programPath!=null && !programPath.isBlank()) {
            DomainFile file=project.getProjectData().getFile(programPath);
            if(file==null || !Program.class.isAssignableFrom(file.getDomainObjectClass())) throw new Failure(404,"PROGRAM_NOT_FOUND","Program does not exist in this project");
            if(tool!=null)program=(Program)file.getOpenedDomainObject(consumer);
            if(program==null)program=(Program)file.getReadOnlyDomainObject(consumer,DomainFile.DEFAULT_VERSION,TaskMonitor.DUMMY);
        }
        String key=project.getProjectLocator().toString()+":"+(program==null?"":program.getDomainFile().getPathname());
        Context context=new Context(project,program,consumer,locks.computeIfAbsent(key,k->new ReentrantLock()),write,guiEdits,binding);
        contexts.put(context.id,context); if(callerId!=null)callerContexts.put(callerId,context); return context;
    }
    private void refresh(Context context) throws Exception {
        if(context.write)throw new Failure(409,"LIVE_WRITE_CONTEXT","Write contexts retain their live program; refresh is only for read contexts");
        if(context.program==null)return;
        if(context.program.canSave() && context.program.isChanged() && !ProgramAccess.isInGui(context.program))throw new Failure(409,"UNSAVED_PROGRAM","Save the retained live program before refreshing");
        Object consumer=new Object();Program program=null;
        if(tool!=null)program=(Program)context.file.getOpenedDomainObject(consumer);
        if(program==null)program=(Program)context.file.getReadOnlyDomainObject(consumer,DomainFile.DEFAULT_VERSION,TaskMonitor.DUMMY);
        Program previous=context.program;Object oldConsumer=context.consumer;
        context.program=program;context.consumer=consumer;
        context.snapshotVersion=context.file.getVersion();context.snapshotModificationNumber=program.getModificationNumber();
        previous.release(oldConsumer);
    }
    static String required(JsonObject request,String name) {
        if(!request.has(name) || request.get(name).isJsonNull() || request.get(name).getAsString().isBlank()) throw new Failure(400,"INVALID_PARAMETER",name+" is required");
        return request.get(name).getAsString();
    }
    public Map<String,Object> describe(Context context) {
        Map<String,Object> result=new LinkedHashMap<>();
        result.put("contextId",context.id); result.put("instanceId",instanceId); result.put("generation",generation);
        result.put("projectName",context.project.getName()); result.put("programPath",context.program==null?null:context.program.getDomainFile().getPathname());
        result.put("checkedOutExclusive",context.file!=null && context.file.isCheckedOutExclusive()); result.put("view",context.program!=null && context.program.canSave()?"live":"snapshot"); result.put("snapshotVersion",context.snapshotVersion); result.put("snapshotModificationNumber",context.snapshotModificationNumber); result.put("write",context.write); result.put("allowGuiEdits",context.allowGuiEdits); return result;
    }
    public boolean hasUnsavedChanges() {
        return contexts.values().stream().anyMatch(c -> c.program!=null && c.program.canSave() && c.program.isChanged() && !ProgramAccess.isInGui(c.program));
    }
    @Override public synchronized void close() {
        if(hasUnsavedChanges()) {
            for(Context context:contexts.values()) if(context.program!=null && context.program.canSave() && context.program.isChanged() && !ProgramAccess.isInGui(context.program)) {
                try {context.file.takeRecoverySnapshot();}catch(IOException ignored) { /* Keep the live consumer either way. */ }
            }
            throw new IllegalStateException("Unsaved program consumers retained; save before closing this runtime");
        }
        for(Context context:contexts.values()) if(context.program!=null) context.program.release(context.consumer);
        contexts.clear(); if(connections!=null)connections.close(); for(GhidraProject project:projects.values()) project.close(); projects.clear();
    }
}
