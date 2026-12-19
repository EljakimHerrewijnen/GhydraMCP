package eu.starsong.ghidra.workbench;

import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.ProgramDiffFilter;
import java.util.*;

/** Bounded, concrete values supplement native difference categories and address ranges. */
final class ReviewDetails {
    private static final int LIMIT=1000;
    static Map<String,Object> describe(int type,AddressSetView changed,Program before,Program after) {
        List<Map<String,Object>> entries=new ArrayList<>();boolean supported=supported(type);
        if(supported) for(Address address:changed.getAddresses(true)) {
            if(entries.size()==LIMIT)break;
            entries.add(Map.of("address",address.toString(),"before",value(type,before,address),"after",value(type,after,address)));
        }
        boolean truncated=changed.getNumAddresses()>LIMIT;
        return Map.of("entries",entries,"complete",supported && !truncated,"truncated",truncated,"supported",supported);
    }
    private static boolean supported(int type) {
        return type==ProgramDiffFilter.FUNCTION_DIFFS || type==ProgramDiffFilter.SYMBOL_DIFFS ||
            (type & ProgramDiffFilter.COMMENT_DIFFS)!=0 || type==ProgramDiffFilter.BYTE_DIFFS ||
            type==ProgramDiffFilter.CODE_UNIT_DIFFS || type==ProgramDiffFilter.REFERENCE_DIFFS;
    }
    private static Object value(int type,Program program,Address address) {
        if(type==ProgramDiffFilter.FUNCTION_DIFFS) {
            Function function=program.getFunctionManager().getFunctionAt(address);
            if(function==null)return Map.of("exists",false);
            List<Map<String,String>> variables=new ArrayList<>();
            for(Variable variable:function.getAllVariables())variables.add(Map.of("name",variable.getName(),"type",variable.getDataType().getPathName(),"storage",variable.getVariableStorage().toString(),"comment",Objects.toString(variable.getComment(),"")));
            Map<String,Object> result=new LinkedHashMap<>();
            result.put("exists",true);result.put("name",function.getName(true));result.put("signature",function.getPrototypeString(true,true));
            result.put("callingConvention",Objects.toString(function.getCallingConventionName(),""));result.put("variadic",function.hasVarArgs());
            result.put("externalEntryPoint",program.getSymbolTable().isExternalEntryPoint(address));result.put("noReturn",function.hasNoReturn());result.put("inline",function.isInline());
            result.put("body",function.getBody().toString());result.put("variables",variables);result.put("comment",Objects.toString(function.getComment(),""));
            result.put("repeatableComment",Objects.toString(function.getRepeatableComment(),""));return result;
        }
        if(type==ProgramDiffFilter.SYMBOL_DIFFS) {
            List<Map<String,Object>> symbols=new ArrayList<>();
            for(Symbol symbol:program.getSymbolTable().getSymbols(address))symbols.add(Map.of("name",symbol.getName(true),"type",symbol.getSymbolType().toString(),"source",symbol.getSource().toString(),"primary",symbol.isPrimary()));
            symbols.sort(Comparator.comparing(item->item.get("name").toString()));return Map.of("symbols",symbols,"externalEntryPoint",program.getSymbolTable().isExternalEntryPoint(address));
        }
        if((type & ProgramDiffFilter.COMMENT_DIFFS)!=0) {
            int commentType=type==ProgramDiffFilter.EOL_COMMENT_DIFFS?CodeUnit.EOL_COMMENT:type==ProgramDiffFilter.PRE_COMMENT_DIFFS?CodeUnit.PRE_COMMENT:type==ProgramDiffFilter.POST_COMMENT_DIFFS?CodeUnit.POST_COMMENT:type==ProgramDiffFilter.PLATE_COMMENT_DIFFS?CodeUnit.PLATE_COMMENT:CodeUnit.REPEATABLE_COMMENT;
            return Objects.toString(program.getListing().getComment(commentType,address),"");
        }
        if(type==ProgramDiffFilter.BYTE_DIFFS) {
            try{return String.format("%02x",program.getMemory().getByte(address)&0xff);}catch(Exception absent){return "uninitialized or absent";}
        }
        if(type==ProgramDiffFilter.CODE_UNIT_DIFFS) {
            CodeUnit unit=program.getListing().getCodeUnitContaining(address);
            if(unit==null)return Map.of("exists",false);
            return Map.of("exists",true,"start",unit.getMinAddress().toString(),"end",unit.getMaxAddress().toString(),"kind",unit instanceof Instruction?"instruction":"data","text",unit.toString());
        }
        List<String> references=new ArrayList<>();
        for(var reference:program.getReferenceManager().getReferencesFrom(address))references.add(reference.toString());
        Collections.sort(references);return references;
    }
}
