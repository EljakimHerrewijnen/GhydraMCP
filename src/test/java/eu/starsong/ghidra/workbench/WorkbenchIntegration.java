package eu.starsong.ghidra.workbench;

import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.backend.GhydraBackend;
import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

public final class WorkbenchIntegration {
    private static final HttpClient client=HttpClient.newHttpClient();
    private static String base,token,generation;
    private static void check(boolean value,String message) { if(!value) throw new AssertionError(message); }
    private static HttpResponse<String> request(String method,String path,String context,String body,String gen,boolean auth) throws Exception {
        var request=HttpRequest.newBuilder(URI.create(base+path));
        if(auth) request.header("Authorization","Bearer "+token);
        if(gen!=null) request.header("X-Ghydra-Generation",gen);
        if(context!=null) request.header("X-Ghydra-Context",context);
        if(path.equals("/workbench/checkin"))request.header("X-Ghydra-User-Action","checkin");
        request.method(method,body==null?HttpRequest.BodyPublishers.noBody():HttpRequest.BodyPublishers.ofString(body));
        return client.send(request.build(),HttpResponse.BodyHandlers.ofString());
    }
    private static JsonObject result(HttpResponse<String> response) {
        check(response.statusCode()==200,response.statusCode()+": "+response.body());
        return JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonObject("result");
    }
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),new HeadlessGhidraApplicationConfiguration());
        Path work=Path.of(args[1]); Path projects=work.resolve("projects"); Files.createDirectory(projects);
        var language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        try(var ignored=new FixtureProject(projects.toString())) {
            for(String name:List.of("Alpha","Beta")) {
                Object consumer=new Object();
                ProgramDB program=new ProgramDB(name,language,language.getDefaultCompilerSpec(),consumer);
                int tx=program.startTransaction("fixture");
                var start=program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
                program.getMemory().createInitializedBlock("text",start,16,(byte)0x90,TaskMonitor.DUMMY,false);
                program.getMemory().setByte(start,(byte)0xc3);
                new ghidra.app.cmd.disassemble.DisassembleCommand(start,null,true).applyTo(program);
                program.getFunctionManager().createFunction(name+"Entry",start,new AddressSet(start,start.add(15)),SourceType.USER_DEFINED);
                program.endTransaction(tx,true);
                ignored.project.getRootFolder().createFile(name,program,TaskMonitor.DUMMY);
                program.release(consumer);
            }
        }
        Path state=work.resolve("runtime");Files.createDirectory(state);Path tokenPath=state.resolve("token");
        token="isolated-fixture-token-"+UUID.randomUUID(); Files.writeString(tokenPath,token);Files.setPosixFilePermissions(tokenPath,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        var runtime=new WorkbenchRuntime(state,tokenPath,true); generation=runtime.generation;
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);var workers=Executors.newFixedThreadPool(4);server.setExecutor(workers);
        var backend=new GhydraBackend(runtime,server.getAddress().getPort());backend.register(server);server.start();base="http://127.0.0.1:"+server.getAddress().getPort();
        try {
            check(result(request("GET","/workbench/status",null,null,null,false)).get("contextCount").getAsInt()==0,"Empty startup");
            check(request("GET","/workbench/contexts",null,null,generation,false).statusCode()==401,"Bearer required");
            check(request("GET","/functions",null,null,generation,true).statusCode()==409,"Missing context must fail");
            JsonObject body=new JsonObject();body.addProperty("projectPath",projects.toString());body.addProperty("projectName","Fixture");
            String project=result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString();
            check(request("GET","/project/files",project,null,generation,true).body().contains("Alpha"),"Project tree");
            check(request("GET","/project",project,null,generation,true).statusCode()==200,"Project metadata");
            check(request("GET","/functions",project,null,generation,true).statusCode()==409,"Program required");
            body.addProperty("programPath","/Alpha");String alpha=result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString();
            body.addProperty("programPath","/Beta");String beta=result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString();
            check(request("GET","/functions",alpha,null,"old-generation",true).statusCode()==409,"Stale generation");
            check(request("POST","/functions",alpha,"{}",generation,true).statusCode()==403,"Read-only mutation");
            check(request("GET","/program",alpha,null,generation,true).statusCode()==200,"Program metadata");
            check(request("POST","/program",alpha,"{}",generation,true).statusCode()==403,"Legacy target bypass");
            var callers=Executors.newFixedThreadPool(2);
            try {
                var a=callers.submit(()->{ for(int i=0;i<12;i++) { var r=request("GET","/functions",alpha,null,generation,true);check(r.statusCode()==200 && r.body().contains("AlphaEntry") && !r.body().contains("BetaEntry"),"Alpha bleed: "+r.body()); } return true; });
                var b=callers.submit(()->{ for(int i=0;i<12;i++) { var r=request("GET","/functions",beta,null,generation,true);check(r.statusCode()==200 && r.body().contains("BetaEntry") && !r.body().contains("AlphaEntry"),"Beta bleed: "+r.body()); } return true; });
                a.get();b.get();
            } finally {callers.shutdownNow();}
            check(request("GET","/functions",null,null,generation,true).statusCode()==409,"Scope cleared after reuse");
            check(request("GET","/analysis/status",alpha,null,generation,true).statusCode()==200,"Analysis status");
            check(request("GET","/functions/1000/decompile",alpha,null,generation,true).body().contains("AlphaEntry"),"Native Alpha decompilation");
            check(request("GET","/functions/1000/decompile",beta,null,generation,true).body().contains("BetaEntry"),"Native Beta decompilation at same address");
            check(request("GET","/functions/1000/decompile",alpha,null,generation,true).body().contains("AlphaEntry"),"Decompiler cache must follow explicit target");
            check(request("GET","/functions/1000/disassembly",alpha,null,generation,true).statusCode()==200,"Disassembly");
            check(request("POST","/workbench/contexts/"+alpha+"/refresh",alpha,"{}",generation,true).statusCode()==200,"Read-only refresh");
            System.out.println("PASS: real programs, project-only browsing, concurrent context isolation, auth, generation, read-only and lifecycle gates");
            if(args.length>2) repositoryChecks(runtime,projects,Integer.parseInt(args[2]));
        } finally {server.stop(0);workers.shutdownNow();backend.close();}
    }
    private static class Manager extends ghidra.framework.project.DefaultProjectManager { Manager(){super();} }
    private static void repositoryChecks(WorkbenchRuntime runtime,Path projects,int port) throws Exception {
        JsonObject connection=new JsonObject();connection.addProperty("id","fixture");connection.addProperty("host","127.0.0.1");connection.addProperty("port",port);connection.addProperty("username","fixture");connection.addProperty("password","wrong");
        check(request("POST","/workbench/connections",null,connection.toString(),generation,true).statusCode()==401,"Bad password must fail");
        connection.addProperty("password","changeme");result(request("POST","/workbench/connections",null,connection.toString(),generation,true));
        check(request("GET","/workbench/connections/fixture/repositories",null,null,generation,true).body().contains("FixtureRepo"),"Repository discovery");
        var server=ghidra.framework.client.ClientUtil.getRepositoryServer("127.0.0.1",port,false);
        var repository=server.getRepository("FixtureRepo");repository.connect();
        var manager=new Manager();var seed=manager.createProject(new ghidra.framework.model.ProjectLocator(projects.toString(),"Seed"),repository,false);
        try {
            var source=runtime.open(JsonParser.parseString("{\"projectPath\":\""+projects+"\",\"projectName\":\"Fixture\",\"programPath\":\"/Alpha\"}").getAsJsonObject());
            var copied=source.file.copyTo(seed.getProjectData().getRootFolder(),TaskMonitor.DUMMY);
            copied.addToVersionControl("synthetic fixture",false,TaskMonitor.DUMMY);

            var gui=new RepositoryConnections(projects.resolve("gui-settings"),()->seed);
            gui.connect(connection);
            check(gui.project("fixture","FixtureRepo")==seed,"GUI binding must retain existing project");
            try {gui.project("fixture","OtherRepository");throw new AssertionError("GUI repository mismatch accepted");}catch(WorkbenchRuntime.Failure expected){check(expected.code.equals("GUI_BINDING_MISMATCH"),"GUI mismatch code");}
            JsonObject wrong=connection.deepCopy();wrong.addProperty("id","wrong-host");wrong.addProperty("host","localhost");
            try {gui.connect(wrong);throw new AssertionError("GUI host mismatch accepted");}catch(WorkbenchRuntime.Failure expected){check(expected.code.equals("GUI_BINDING_MISMATCH"),"GUI host mismatch code");}
            gui.close();check(seed.getProjectData().getFile("/Alpha")!=null,"GUI adapter must not close the existing project");
        } finally {seed.close();}
        JsonObject body=new JsonObject();body.addProperty("id","writer");body.addProperty("connectionId","fixture");body.addProperty("repository","FixtureRepo");body.addProperty("programPath","/Alpha");body.addProperty("write",true);
        String context=result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString();
        check(context.equals(result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString()),"Idempotent context");
        body.addProperty("programPath","/different");check(request("POST","/workbench/contexts",null,body.toString(),generation,true).statusCode()==409,"Immutable binding");body.addProperty("programPath","/Alpha");
        check(request("PATCH","/functions/1000/properties",context,"{\"variadic\":true}",generation,true).statusCode()==409,"Mutation before checkout");
        String operation="{\"contextId\":\""+context+"\"}";
        result(request("POST","/workbench/checkout",null,operation,generation,true));
        body.addProperty("id","writer-conflict");String second=result(request("POST","/workbench/contexts",null,body.toString(),generation,true)).get("contextId").getAsString();
        check(request("POST","/workbench/checkout",null,"{\"contextId\":\""+second+"\"}",generation,true).statusCode()==409,"Conflicting writer");
        var mutation=request("PATCH","/functions/1000/properties",context,"{\"variadic\":true}",generation,true);check(mutation.statusCode()==200,"Native edit: "+mutation.body());
        result(request("POST","/workbench/save",null,operation,generation,true));
        var review=result(request("POST","/workbench/review",null,operation,generation,true));
        check(review.getAsJsonObject("summary").has("FUNCTION_DIFFS"),"Native differences: "+review);
        check(review.get("complete").getAsBoolean(),"Supported review is complete");
        var changes=review.getAsJsonObject("summary").getAsJsonObject("FUNCTION_DIFFS").getAsJsonObject("changes").getAsJsonArray("entries");
        check(!changes.get(0).getAsJsonObject().getAsJsonObject("before").get("variadic").getAsBoolean() && changes.get(0).getAsJsonObject().getAsJsonObject("after").get("variadic").getAsBoolean(),"Concrete before/after function review");
        JsonObject checkin=new JsonObject();checkin.addProperty("contextId",context);checkin.addProperty("reviewToken",review.get("reviewToken").getAsString());checkin.addProperty("comment","user reviewed synthetic change");
        check(request("PATCH","/functions/1000/properties",context,"{\"external_entry_point\":true}",generation,true).statusCode()==200,"Second mutation");
        check(request("POST","/workbench/checkin",null,checkin.toString(),generation,true).statusCode()==409,"Stale review rejected");
        review=result(request("POST","/workbench/review",null,operation,generation,true));checkin.addProperty("reviewToken",review.get("reviewToken").getAsString());
        var checked=result(request("POST","/workbench/checkin",null,checkin.toString(),generation,true));
        check(checked.get("latestVersion").getAsInt()==2,"Native check-in version");
        check(request("POST","/workbench/checkin",null,checkin.toString(),generation,true).statusCode()==409,"Check-in replay denied");
        JsonObject writerBinding=body.deepCopy();writerBinding.addProperty("id","writer");
        var writer=runtime.open(writerBinding);String releasePath="/workbench/contexts/"+context;
        int transaction=writer.program.startTransaction("release busy fixture");
        try {check(request("DELETE",releasePath,context,null,generation,true).statusCode()==409,"Active transaction prevents release");}
        finally {writer.program.endTransaction(transaction,false);}
        transaction=writer.program.startTransaction("unsaved release fixture");
        writer.program.getFunctionManager().getFunctionAt(writer.program.getMinAddress()).setComment("unsaved fixture comment");
        writer.program.endTransaction(transaction,true);
        check(request("DELETE",releasePath,context,null,generation,true).statusCode()==409,"Unsaved changes prevent release");
        result(request("POST","/workbench/save",null,operation,generation,true));
        result(request("DELETE",releasePath,context,null,generation,true));
        check(writer.file.isCheckedOutExclusive(),"Release preserves native exclusive checkout");
        check(request("GET","/functions",context,null,generation,true).statusCode()==409,"Released context no longer authorizes reads");
        result(request("POST","/workbench/checkout",null,"{\"contextId\":\""+second+"\"}",generation,true));
        String recreated=result(request("POST","/workbench/contexts",null,writerBinding.toString(),generation,true)).get("contextId").getAsString();
        check(!recreated.equals(context),"Release removes idempotency entry");
        check(request("POST","/workbench/checkout",null,"{\"contextId\":\""+recreated+"\"}",generation,true).statusCode()==409,"Transferred writer still exclusive");
        result(request("DELETE","/workbench/contexts/"+recreated,recreated,null,generation,true));
        System.out.println("PASS: explicit context release rejects busy/unsaved data, preserves native checkout, and transfers writer ownership");
        System.out.println("PASS: password auth, repository discovery, GUI binding mismatch gates, idempotent bindings, exclusive/conflicting writers, native save/diff, stale review and user check-in replay gate");
        runtime.close();
        reopenedChecks(projects.getParent().resolve("runtime"),connection,body);
    }
    private static void reopenedChecks(Path state,JsonObject connection,JsonObject binding) throws Exception {
        String oldBase=base,oldGeneration=generation;
        WorkbenchRuntime reopened=new WorkbenchRuntime(state,state.resolve("token"),false);
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);var workers=Executors.newFixedThreadPool(2);server.setExecutor(workers);
        var backend=new GhydraBackend(reopened,server.getAddress().getPort());backend.register(server);server.start();base="http://127.0.0.1:"+server.getAddress().getPort();generation=reopened.generation;
        try {
            check(!oldGeneration.equals(generation),"Reopen needs a new generation");
            result(request("POST","/workbench/connections",null,connection.toString(),generation,true));
            binding.addProperty("id","restored-writer");
            String context=result(request("POST","/workbench/contexts",null,binding.toString(),generation,true)).get("contextId").getAsString();
            String operation="{\"contextId\":\""+context+"\"}";
            var restored=result(request("POST","/workbench/checkout",null,operation,generation,true));
            check(restored.get("version").getAsInt()==2,"Persisted checkout version");
            check(result(request("GET","/functions/1000/properties",context,null,generation,true)).get("externalEntryPoint").getAsBoolean(),"Persisted native edits");
            var nativeContext=reopened.open(binding);
            Path receipt=state.resolve("checkins").resolve(RepositoryConnections.hash(nativeContext.project.getProjectLocator()+":"+nativeContext.file.getFileID())+".json");
            Files.writeString(receipt,"{\"state\": \"uncertain\"}");
            check(request("PATCH","/functions/1000/properties",context,"{\"variadic\":false}",generation,true).statusCode()==409,"Uncertain check-in blocks mutation");
            check(request("POST","/workbench/review",null,operation,generation,true).statusCode()==409,"Uncertain check-in blocks new review");
            Files.writeString(receipt,"{broken");
            check(request("POST","/workbench/review",null,operation,generation,true).statusCode()==500,"Malformed receipt fails closed");
            Files.writeString(receipt,"{}");
            check(request("POST","/workbench/review",null,operation,generation,true).statusCode()==409,"Missing receipt state fails closed");
            Files.delete(receipt); // Explicit fixture repair only; production has no auto-clear route.
            var nativeProgram=nativeContext.program;
            eu.starsong.ghidra.workbench.RequestContext.enter(nativeContext);
            try {eu.starsong.ghidra.util.ApiAnalysis.start(nativeProgram,true);}
            finally {eu.starsong.ghidra.workbench.RequestContext.clear();}
            check(eu.starsong.ghidra.util.ApiAnalysis.cancelAndAwait(10),"Analysis cancellation must drain");
            check(nativeProgram.getCurrentTransactionInfo()==null,"Analysis transaction must finish before project close");
            check(nativeProgram.getFunctionManager().getFunctionAt(nativeProgram.getMinAddress()).hasVarArgs(),"Prior committed edit survives analysis cancellation");
            System.out.println("PASS: persisted checkout/edits, malformed and uncertain receipts fail closed, and background analysis drains before project close");
        } finally {server.stop(0);workers.shutdownNow();backend.close();base=oldBase;generation=oldGeneration;}
    }
    private static class FixtureView implements AutoCloseable {
        final GhidraProject project;
        FixtureView(String path)throws Exception {project=GhidraProject.openProject(path,"Fixture",true);}
        public void close(){project.close();}
    }
    private static class FixtureProject implements AutoCloseable {
        final GhidraProject project;
        FixtureProject(String path) throws Exception {project=GhidraProject.createProject(path,"Fixture",false);}
        public void close(){project.close();}
    }
}
