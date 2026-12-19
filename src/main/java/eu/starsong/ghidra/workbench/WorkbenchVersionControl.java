package eu.starsong.ghidra.workbench;

import com.google.gson.JsonObject;
import eu.starsong.ghidra.util.*;
import ghidra.framework.data.CheckinHandler;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.util.ProgramDiff;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.util.task.TaskMonitor;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Native exclusive checkout, exact-revision review, and durable non-replayable check-in. */
final class WorkbenchVersionControl {
    private record Review(String token,long modification,int version,long checkout,Map<String,Object> summary) {}
    private final Map<String,Review> reviews=new java.util.concurrent.ConcurrentHashMap<>();
    private final Map<String,String> writers=new java.util.concurrent.ConcurrentHashMap<>();
    private final Path state;
    WorkbenchVersionControl(Path state){this.state=state;}
    private Path receipt(WorkbenchRuntime.Context context) throws Exception {
        if(state==null) return null;
        Path directory=state.resolve("checkins");Files.createDirectories(directory);
        return directory.resolve(RepositoryConnections.hash(context.project.getProjectLocator()+":"+context.file.getFileID())+".json");
    }
    /** Release only this context's reservation; the native exclusive checkout stays intact. */
    void release(WorkbenchRuntime.Context context) {
        reviews.remove(context.id);
        writers.entrySet().removeIf(entry->entry.getValue().equals(context.id));
    }
    void requireWritable(WorkbenchRuntime.Context context) {
        if(!context.write)throw new WorkbenchRuntime.Failure(403,"READ_ONLY_CONTEXT","Context does not grant write permission");
        if(context.program==null)throw new WorkbenchRuntime.Failure(409,"PROGRAM_REQUIRED","Context has no program");
        if(!context.file.isCheckedOutExclusive() || !context.program.canSave())throw new WorkbenchRuntime.Failure(409,"EXCLUSIVE_CHECKOUT_REQUIRED","Checkout exclusively before editing");
        if(!context.id.equals(writers.get(context.project.getProjectLocator()+":"+context.file.getPathname())))throw new WorkbenchRuntime.Failure(409,"WRITER_CONFLICT","This context does not own the native checkout");
        if(ProgramAccess.isInGui(context.program) && !context.allowGuiEdits)throw new WorkbenchRuntime.Failure(403,"GUI_EDIT_PERMISSION_REQUIRED","Explicit GUI editing permission is required");
        if(ApiAnalysis.isRunning(context.program) || context.program.getCurrentTransactionInfo()!=null || context.program.isLocked())throw new WorkbenchRuntime.Failure(409,"PROGRAM_BUSY","Analysis or another program transaction is active");
        try {
            Path receipt=receipt(context);
            if(receipt!=null && Files.exists(receipt)) {
                JsonObject record=com.google.gson.JsonParser.parseString(Files.readString(receipt)).getAsJsonObject();
                if(!record.has("state") || !"complete".equals(record.get("state").getAsString()))throw new WorkbenchRuntime.Failure(409,"CHECKIN_UNCERTAIN","Previous check-in requires user reconciliation; no mutations or retry allowed");
            }
        } catch(WorkbenchRuntime.Failure failure){throw failure;}
          catch(Exception failure){throw new WorkbenchRuntime.Failure(500,"RECEIPT_UNAVAILABLE","Cannot establish check-in state");}
    }
    Object execute(String operation,WorkbenchRuntime.Context context,JsonObject body) throws Exception {
        if(context.program==null)throw new WorkbenchRuntime.Failure(409,"PROGRAM_REQUIRED","Context has no program");
        if(operation.equals("checkout"))return checkout(context);
        requireWritable(context);
        if(operation.equals("save")){context.program.save("Workbench local save",TaskMonitor.DUMMY);reviews.remove(context.id);return state(context);}
        if(operation.equals("review"))return review(context);
        if(operation.equals("checkin"))return checkin(context,body);
        throw new WorkbenchRuntime.Failure(404,"ENDPOINT_NOT_FOUND","Unknown version-control operation");
    }
    private Object checkout(WorkbenchRuntime.Context context) throws Exception {
        if(!context.write)throw new WorkbenchRuntime.Failure(403,"READ_ONLY_CONTEXT","Context does not grant write permission");
        DomainFile file=context.file;
        String key=context.project.getProjectLocator()+":"+file.getPathname();
        String writer=writers.get(key);
        if(writer!=null && !writer.equals(context.id))throw new WorkbenchRuntime.Failure(409,"WRITER_CONFLICT","Another context owns this program checkout");
        if(file.canRecover())throw new WorkbenchRuntime.Failure(409,"RECOVERY_REQUIRED","Native recovery data exists; resolve it explicitly before opening this checkout");
        if(!file.isVersioned())throw new WorkbenchRuntime.Failure(409,"VERSIONED_PROGRAM_REQUIRED","Program must already exist in the repository");
        if(file.isCheckedOut() && !file.isCheckedOutExclusive())throw new WorkbenchRuntime.Failure(409,"EXCLUSIVE_CHECKOUT_REQUIRED","Existing non-exclusive checkout must be resolved by the user");
        if(!file.isCheckedOut() && !file.checkout(true,TaskMonitor.DUMMY))throw new WorkbenchRuntime.Failure(409,"CHECKOUT_CONFLICT","Exclusive checkout is unavailable");
        if(!file.isCheckedOutExclusive())throw new WorkbenchRuntime.Failure(409,"CHECKOUT_CONFLICT","Native exclusive checkout was not acquired");
        if(!context.program.canSave()) {
            Program previous=context.program;
            Program writable=(Program)file.getDomainObject(context.consumer,false,false,TaskMonitor.DUMMY);
            if(ProgramAccess.isInGui(writable) && !context.allowGuiEdits){writable.release(context.consumer);throw new WorkbenchRuntime.Failure(403,"GUI_EDIT_PERMISSION_REQUIRED","Program is open in a GUI; explicit permission required");}
            context.program=writable;previous.release(context.consumer);
        }
        writers.put(key,context.id);
        requireWritable(context);return state(context);
    }
    private Map<String,Object> state(WorkbenchRuntime.Context context) {
        return Map.of("contextId",context.id,"programPath",context.file.getPathname(),"checkedOutExclusive",context.file.isCheckedOutExclusive(),"version",context.file.getVersion(),"latestVersion",context.file.getLatestVersion(),"modified",context.program.isChanged(),"modificationNumber",context.program.getModificationNumber());
    }
    private Object review(WorkbenchRuntime.Context context) throws Exception {
        NonInteractiveCheckin.validate(context.file);
        context.program.save("Workbench review save",TaskMonitor.DUMMY);
        long modification=context.program.getModificationNumber();
        var checkout=context.file.getCheckoutStatus();
        Object consumer=new Object();
        Program baseline=(Program)context.file.getReadOnlyDomainObject(consumer,checkout.getCheckoutVersion(),TaskMonitor.DUMMY);
        Map<String,Object> summary=new LinkedHashMap<>();
        boolean complete=true;
        try {
            ProgramDiff diff=new ProgramDiff(baseline,context.program);
            for(int type:ProgramDiffFilter.getPrimaryTypes()) {
                AddressSetView changed=diff.getDifferences(new ProgramDiffFilter(type),TaskMonitor.DUMMY);
                if(changed.isEmpty())continue;
                List<Map<String,String>> ranges=new ArrayList<>();
                for(AddressRange range:changed.getAddressRanges()) {if(ranges.size()==200)break;ranges.add(Map.of("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString()));}
                Map<String,Object> details=ReviewDetails.describe(type,changed,baseline,context.program);
                complete &= Boolean.TRUE.equals(details.get("complete"));
                summary.put(ProgramDiffFilter.typeToName(type),Map.of("addressCount",changed.getNumAddresses(),"rangeCount",changed.getNumAddressRanges(),"ranges",ranges,"truncated",changed.getNumAddressRanges()>ranges.size(),"changes",details));
            }
            summary.put("scope","Native ProgramDiff categories; global options and unused datatype definitions are listed separately");
            var options=optionDifferences(baseline,context.program);var datatypes=datatypeDifferences(baseline,context.program);
            complete &= options.size()<=1000 && datatypes.size()<=1000;
            summary.put("options",options.subList(0,Math.min(1000,options.size())));
            summary.put("dataTypes",datatypes.subList(0,Math.min(1000,datatypes.size())));
            summary.put("complete",complete);summary.put("truncated",options.size()>1000 || datatypes.size()>1000);
            if(!complete)summary.put("limitation","Review contains unsupported categories or truncated detail; check-in is disabled until reviewed through native Ghidra");
        } finally {baseline.release(consumer);}
        if(context.program.getModificationNumber()!=modification)throw new WorkbenchRuntime.Failure(409,"REVIEW_STALE","Program changed while collecting review");
        Review review=new Review(UUID.randomUUID().toString(),modification,checkout.getCheckoutVersion(),checkout.getCheckoutId(),summary);
        reviews.put(context.id,review);
        return Map.of("contextId",context.id,"reviewToken",review.token,"revision",revision(review),"summary",summary,"complete",complete);
    }
    private static List<Map<String,String>> optionDifferences(Program baseline,Program current) {
        List<Map<String,String>> changes=new ArrayList<>();Set<String> groups=new TreeSet<>();groups.addAll(baseline.getOptionsNames());groups.addAll(current.getOptionsNames());
        for(String group:groups) {var a=baseline.getOptions(group);var b=current.getOptions(group);Set<String> names=new TreeSet<>(a.getOptionNames());names.addAll(b.getOptionNames());for(String name:names) {String before=String.valueOf(a.getObject(name,null)),after=String.valueOf(b.getObject(name,null));if(!before.equals(after))changes.add(Map.of("option",group+"/"+name,"before",before,"after",after));}}
        return changes;
    }
    private static List<Map<String,String>> datatypeDifferences(Program baseline,Program current) {
        Map<String,String> before=new TreeMap<>(),after=new TreeMap<>();baseline.getDataTypeManager().getAllDataTypes().forEachRemaining(t->before.put(t.getPathName(),t.toString()));current.getDataTypeManager().getAllDataTypes().forEachRemaining(t->after.put(t.getPathName(),t.toString()));
        Set<String> names=new TreeSet<>(before.keySet());names.addAll(after.keySet());List<Map<String,String>> result=new ArrayList<>();for(String name:names)if(!Objects.equals(before.get(name),after.get(name)))result.add(Map.of("path",name,"before",before.getOrDefault(name,""),"after",after.getOrDefault(name,"")));return result;
    }
    private static String revision(Review review){return review.checkout+":"+review.version+":"+review.modification;}
    private Object checkin(WorkbenchRuntime.Context context,JsonObject body) throws Exception {
        String token=WorkbenchRuntime.required(body,"reviewToken");String comment=WorkbenchRuntime.required(body,"comment");
        Review review=reviews.get(context.id);var checkout=context.file.getCheckoutStatus();
        if(review==null || !review.token.equals(token) || review.modification!=context.program.getModificationNumber() || context.program.isChanged() || checkout==null || checkout.getCheckoutId()!=review.checkout || checkout.getCheckoutVersion()!=review.version || context.file.getLatestVersion()!=review.version)throw new WorkbenchRuntime.Failure(409,"REVIEW_STALE","Review is missing, consumed or no longer matches the program/repository revision");
        if(!Boolean.TRUE.equals(review.summary.get("complete")))throw new WorkbenchRuntime.Failure(409,"REVIEW_INCOMPLETE","Concrete review is incomplete; use native Ghidra review/check-in");
        if(ProgramAccess.isInGui(context.program))throw new WorkbenchRuntime.Failure(409,"PROGRAM_IN_GUI","Check-in requires closing the GUI program so concurrent GUI edits cannot invalidate the review");
        NonInteractiveCheckin.validate(context.file);
        Path receipt=receipt(context);
        writeReceipt(receipt,"uncertain",context,review);
        reviews.remove(context.id);
        try {
            NonInteractiveCheckin.checkin(context.file,new CheckinHandler(){public boolean keepCheckedOut(){return true;}public String getComment(){return comment;}public boolean createKeepFile(){return false;}},TaskMonitor.DUMMY);
            writeReceipt(receipt,"complete",context,review);
            return state(context);
        } catch(Exception failure){throw new WorkbenchRuntime.Failure(409,"CHECKIN_UNCERTAIN","Check-in outcome is uncertain; inspect native repository and local checkout before any further mutation");}
    }
    private static void writeReceipt(Path path,String state,WorkbenchRuntime.Context context,Review review) throws Exception {
        if(path==null)throw new WorkbenchRuntime.Failure(409,"PERSISTENT_RECEIPT_REQUIRED","Check-in requires a managed runtime with persistent operation receipts");
        String json="{\"state\":\""+state+"\",\"contextId\":\""+context.id+"\",\"reviewToken\":\""+review.token+"\",\"revision\":\""+revision(review)+"\"}";
        Path temporary=Files.createTempFile(path.getParent(),"receipt-",".tmp");
        try(FileChannel channel=FileChannel.open(temporary,StandardOpenOption.WRITE)){channel.write(StandardCharsets.UTF_8.encode(json));channel.force(true);}
        Files.move(temporary,path,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        try(FileChannel directory=FileChannel.open(path.getParent(),StandardOpenOption.READ)){directory.force(true);}
    }
}
