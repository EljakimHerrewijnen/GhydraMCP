package eu.starsong.ghidra.util;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class GhidraUtil {

    private static final String DB_VARIABLE_ID_PREFIX = "db:";
    private static final String PARAMETER_VARIABLE_ID_PREFIX = "param:";
    private static final String LOCAL_VARIABLE_ID_PREFIX = "local:";
    private static final String DECOMPILER_VARIABLE_ID_PREFIX = "decomp:";

    public static class SignatureUpdateResult {
        private final boolean success;
        private final String message;

        private SignatureUpdateResult(boolean success, String message) {
            this.success = success;
            this.message = message;
        }

        public static SignatureUpdateResult success(String message) {
            return new SignatureUpdateResult(true, message);
        }

        public static SignatureUpdateResult failure(String message) {
            return new SignatureUpdateResult(false, message);
        }

        public boolean isSuccess() {
            return success;
        }

        public String getMessage() {
            return message;
        }
    }

    /**
     * Parse an integer from a string, or return defaultValue if null/invalid.
     */
    public static int parseIntOrDefault(String val, int defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Integer.parseInt(val);
        }
        catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Finds a data type by name within the program's data type managers.
     * @param program The current program.
     * @param dataTypeName The name of the data type to find.
     * @return The found DataType, or null if not found.
     */
    public static DataType findDataType(Program program, String dataTypeName) {
        if (program == null || dataTypeName == null || dataTypeName.isEmpty()) {
            return null;
        }
        DataTypeManager dtm = program.getDataTypeManager();
        List<DataType> foundTypes = new ArrayList<>();
        dtm.findDataTypes(dataTypeName, foundTypes);

        if (!foundTypes.isEmpty()) {
            // Prefer the first match, might need more sophisticated logic
            // if multiple types with the same name exist in different categories.
            return foundTypes.get(0);
        } else {
            Msg.warn(GhidraUtil.class, "Data type not found: " + dataTypeName);
            return null;
        }
    }

    /**
     * Resolves a data type by name using multiple lookup strategies.
     * Tries direct path lookup, search by name, function signature parser,
     * and built-in primitive type constructors as fallbacks.
     *
     * @param program The current program (used for DataTypeManager access)
     * @param dataTypeName The name of the data type to resolve
     * @return The resolved DataType, or null if not found by any strategy
     */
    public static DataType resolveDataType(Program program, String dataTypeName) {
        if (program == null || dataTypeName == null || dataTypeName.isEmpty()) {
            return null;
        }

        DataTypeManager dtm = program.getDataTypeManager();
        String normalizedName = dataTypeName.trim();

        // Try direct path lookup for absolute category names
        DataType dataType = null;
        if (normalizedName.startsWith("/")) {
            dataType = dtm.getDataType(normalizedName);
        } else {
            dataType = dtm.getDataType("/" + normalizedName);
        }

        // Try search by name if exact path lookup failed
        if (dataType == null) {
            try {
                List<DataType> foundTypes = new ArrayList<>();
                dtm.findDataTypes(normalizedName, foundTypes);
                if (!foundTypes.isEmpty()) {
                    dataType = foundTypes.get(0);
                }
            } catch (Exception ignored) {
                // ignore search failures
            }
        }

        if (dataType == null) {
            dataType = findDataType(program, normalizedName);
        }

        // Try function signature parser for typedefs and function-pointer prototypes
        if (dataType == null) {
            try {
                String parserInput = normalizeFunctionPointerPrototype(normalizedName);
                ghidra.app.util.parser.FunctionSignatureParser parser =
                    new ghidra.app.util.parser.FunctionSignatureParser(dtm, null);
                dataType = parser.parse(null, parserInput);
            } catch (Exception e) {
                Msg.debug(GhidraUtil.class, "Function signature parser failed for '" + dataTypeName + "': " + e.getMessage());
            }
        }

        // Try built-in primitive types as a last resort
        if (dataType == null) {
            switch (normalizedName.toLowerCase()) {
                case "byte":
                    dataType = new ghidra.program.model.data.ByteDataType();
                    break;
                case "char":
                    dataType = new ghidra.program.model.data.CharDataType();
                    break;
                case "word":
                    dataType = new ghidra.program.model.data.WordDataType();
                    break;
                case "dword":
                    dataType = new ghidra.program.model.data.DWordDataType();
                    break;
                case "qword":
                    dataType = new ghidra.program.model.data.QWordDataType();
                    break;
                case "float":
                    dataType = new ghidra.program.model.data.FloatDataType();
                    break;
                case "double":
                    dataType = new ghidra.program.model.data.DoubleDataType();
                    break;
                case "int":
                case "int32_t":
                    dataType = new ghidra.program.model.data.IntegerDataType();
                    break;
                case "uint8_t":
                    dataType = new ghidra.program.model.data.ByteDataType();
                    break;
                case "uint16_t":
                    dataType = new ghidra.program.model.data.WordDataType();
                    break;
                case "uint32_t":
                    dataType = new ghidra.program.model.data.UnsignedIntegerDataType();
                    break;
                case "uint64_t":
                    dataType = new ghidra.program.model.data.QWordDataType();
                    break;
                case "int8_t":
                    dataType = new ghidra.program.model.data.ByteDataType();
                    break;
                case "int16_t":
                    dataType = new ghidra.program.model.data.WordDataType();
                    break;
                case "int64_t":
                    dataType = new ghidra.program.model.data.QWordDataType();
                    break;
                case "long":
                    dataType = new ghidra.program.model.data.LongDataType();
                    break;
                case "pointer":
                    dataType = new ghidra.program.model.data.PointerDataType();
                    break;
                case "string":
                    dataType = new ghidra.program.model.data.StringDataType();
                    break;
            }
        }

        return dataType;
    }

    private static String normalizeFunctionPointerPrototype(String dataTypeName) {
        if (dataTypeName == null || dataTypeName.isEmpty()) {
            return dataTypeName;
        }

        String normalized = dataTypeName.trim();

        // Support typedef style declarations
        if (normalized.toLowerCase().startsWith("typedef ")) {
            normalized = normalized.substring("typedef ".length()).trim();
        }

        // Strip trailing semicolons
        if (normalized.endsWith(";")) {
            normalized = normalized.substring(0, normalized.length() - 1).trim();
        }

        // Normalize function-pointer declarations such as 'int (*callback)(int)'
        normalized = normalized.replaceAll("\\(\\*\\s*[^)]+\\)", "(*__callback__)");
        normalized = normalized.replaceAll("\\(\\*\\)\\s*", "(*__callback__)");

        return normalized;
    }

    /**
     * Gets the current address as a string from the Ghidra tool.
     * @param tool The Ghidra plugin tool.
     * @return The current address as a string, or null if not available.
     */
    public static String getCurrentAddressString(PluginTool tool) {
        if (tool == null) {
            return null;
        }

        // Get current program
        ProgramManager programManager = tool.getService(ProgramManager.class);
        if (programManager == null) {
            return null;
        }

        Program program = programManager.getCurrentProgram();
        if (program == null) {
            return null;
        }

        // Get the current cursor location using CodeViewerService
        ghidra.app.services.CodeViewerService codeViewerService = tool.getService(ghidra.app.services.CodeViewerService.class);
        if (codeViewerService == null) {
            // Fallback to program's entry point if service not available
            return program.getImageBase().toString();
        }

        ghidra.program.util.ProgramLocation currentLocation = codeViewerService.getCurrentLocation();
        if (currentLocation == null) {
            // Fallback to program's entry point if location not available
            return program.getImageBase().toString();
        }

        // Return the current address
        return currentLocation.getAddress().toString();
    }

    /**
     * Gets information about the current function in the Ghidra tool.
     * @param tool The Ghidra plugin tool.
     * @param program The current program.
     * @return A map containing information about the current function, or an empty map if not available.
     */
    public static Map<String, Object> getCurrentFunctionInfo(PluginTool tool, Program program) {
        Map<String, Object> result = new HashMap<>();

        if (tool == null || program == null) {
            return result;
        }

        // Get the current cursor location using CodeViewerService
        ghidra.app.services.CodeViewerService codeViewerService = tool.getService(ghidra.app.services.CodeViewerService.class);
        if (codeViewerService == null) {
            return result;
        }

        ghidra.program.util.ProgramLocation currentLocation = codeViewerService.getCurrentLocation();
        if (currentLocation == null) {
            return result;
        }

        // Get the function at the current location
        Address currentAddress = currentLocation.getAddress();
        FunctionManager functionManager = program.getFunctionManager();
        Function function = functionManager.getFunctionContaining(currentAddress);

        if (function == null) {
            // If we couldn't find a function at the current address, return the first function as a fallback
            for (Function f : functionManager.getFunctions(true)) {
                function = f;
                break;
            }

            if (function == null) {
                return result;
            }
        }

        // Build the function info
        result.put("name", function.getName());
        result.put("address", function.getEntryPoint().toString());
        result.put("signature", function.getSignature().getPrototypeString());

        // Add more details
        if (function.getReturnType() != null) {
            result.put("returnType", function.getReturnType().getName());
        }

        if (function.getCallingConventionName() != null) {
            result.put("callingConvention", function.getCallingConventionName());
        }

        // Add parameters
        List<Map<String, String>> parameters = new ArrayList<>();
        for (Parameter param : function.getParameters()) {
            Map<String, String> paramInfo = new HashMap<>();
            paramInfo.put("name", param.getName());
            paramInfo.put("type", param.getDataType().getName());
            parameters.add(paramInfo);
        }
        result.put("parameters", parameters);

        return result;
    }

    /**
     * Gets information about a function by its name or address.
     * @param program The current program.
     * @param addressOrName The function address or name.
     * @return A map containing information about the function, or null if not found.
     */
    public static Map<String, Object> getFunctionInfoByAddress(Program program, String addressOrName) {
        if (program == null || addressOrName == null || addressOrName.isEmpty()) {
            return null;
        }

        Function function = null;

        // First try to interpret as an address
        try {
            Address address = program.getAddressFactory().getAddress(addressOrName);
            if (address != null) {
                function = program.getFunctionManager().getFunctionAt(address);
                if (function == null) {
                    function = program.getFunctionManager().getFunctionContaining(address);
                }
            }
        } catch (Exception e) {
            // Not a valid address, try as a name
            Msg.debug(GhidraUtil.class, "Could not interpret as address: " + addressOrName);
        }

        // If not found by address, try by name
        if (function == null) {
            for (Function f : program.getFunctionManager().getFunctions(true)) {
                if (f.getName().equals(addressOrName)) {
                    function = f;
                    break;
                }
            }
        }

        if (function == null) {
            return null;
        }

        // Build the function info
        Map<String, Object> result = new HashMap<>();
        result.put("name", function.getName());
        result.put("address", function.getEntryPoint().toString());
        result.put("signature", function.getSignature().getPrototypeString());

        // Add more details
        if (function.getReturnType() != null) {
            result.put("returnType", function.getReturnType().getName());
        }

        if (function.getCallingConventionName() != null) {
            result.put("callingConvention", function.getCallingConventionName());
        }

        return result;
    }

    /**
     * Gets information about a function at the specified address.
     * @param program The current program.
     * @param addressStr The address as a string.
     * @return A map containing information about the function, or an empty map if not found.
     */
    public static Map<String, Object> getFunctionByAddress(Program program, String addressStr) {
        Map<String, Object> result = new HashMap<>();

        if (program == null || addressStr == null || addressStr.isEmpty()) {
            return result;
        }

        AddressFactory addressFactory = program.getAddressFactory();
        Address address;

        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            Msg.error(GhidraUtil.class, "Invalid address format: " + addressStr, e);
            return result;
        }

        if (address == null) {
            return result;
        }

        FunctionManager functionManager = program.getFunctionManager();
        Function function = functionManager.getFunctionAt(address);

        if (function == null) {
            function = functionManager.getFunctionContaining(address);
        }

        if (function == null) {
            return result;
        }

        result.put("name", function.getName());
        result.put("address", function.getEntryPoint().toString());
        result.put("signature", function.getSignature().getPrototypeString());

        // Add decompilation
        String decompilation = decompileFunction(function);
        result.put("decompilation", decompilation != null ? decompilation : "");

        return result;
    }

    /**
     * Decompiles a function at the specified address.
     * @param program The current program.
     * @param addressStr The address as a string.
     * @return A map containing the decompilation result, or an empty map if not found.
     */
    public static Map<String, Object> decompileFunction(Program program, String addressStr) {
        Map<String, Object> result = new HashMap<>();

        if (program == null || addressStr == null || addressStr.isEmpty()) {
            return result;
        }

        AddressFactory addressFactory = program.getAddressFactory();
        Address address;

        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            Msg.error(GhidraUtil.class, "Invalid address format: " + addressStr, e);
            return result;
        }

        if (address == null) {
            return result;
        }

        FunctionManager functionManager = program.getFunctionManager();
        Function function = functionManager.getFunctionAt(address);

        if (function == null) {
            function = functionManager.getFunctionContaining(address);
        }

        if (function == null) {
            return result;
        }

        String decompilation = decompileFunction(function);
        result.put("decompilation", decompilation != null ? decompilation : "");

        return result;
    }


    /**
     * Helper method to decompile a function.
     * @param function The function to decompile.
     * @return The decompiled code as a string, or null if decompilation failed.
     */
    public static String decompileFunction(Function function) {
        return decompileFunction(function, true, 30);
    }

    /**
     * Helper method to decompile a function with configurable options.
     * @param function The function to decompile.
     * @param showConstants If true, show actual constant values (strings, numbers) instead of placeholder addresses
     * @param timeout Timeout in seconds for decompilation
     * @return The decompiled code as a string, or null if decompilation failed.
     */
    public static String decompileFunction(Function function, boolean showConstants, int timeout) {
        if (function == null) {
            return null;
        }

        Program program = function.getProgram();
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();

        // Configure constant display - when true, shows actual values instead of DAT_* placeholders
        if (showConstants) {
            options.setEliminateUnreachable(true);
            options.grabFromProgram(program);
        }

        decompiler.setOptions(options);
        decompiler.openProgram(program);

        try {
            DecompileResults results = decompiler.decompileFunction(function, timeout, TaskMonitor.DUMMY);
            if (results.decompileCompleted()) {
                return results.getDecompiledFunction().getC();
            } else {
                Msg.warn(GhidraUtil.class, "Decompilation failed for function: " + function.getName());
                return "// Decompilation failed for " + function.getName();
            }
        } catch (Exception e) {
            Msg.error(GhidraUtil.class, "Error during decompilation of function: " + function.getName(), e);
            return "// Error during decompilation: " + e.getMessage();
        } finally {
            decompiler.dispose();
        }
    }

    /**
     * Gets information about variables in a function using a pre-decompiled HighFunction.
     * Avoids creating a new DecompInterface when results are already cached.
     *
     * @param function The function to get variables from.
     * @param highFunc The pre-decompiled HighFunction (may be null, in which case
     *                 only database variables are returned).
     * @return A list of maps containing information about each variable.
     */
    public static List<Map<String, Object>> getFunctionVariables(Function function, HighFunction highFunc) {
        List<Map<String, Object>> variables = new ArrayList<>();

        if (function == null) {
            return variables;
        }

        // Add parameters
        for (Parameter param : function.getParameters()) {
            Map<String, Object> varInfo = new HashMap<>();
            varInfo.put("name", param.getName());
            String dataTypeName = param.getDataType().getName();
            varInfo.put("type", dataTypeName);
            varInfo.put("dataType", dataTypeName);
            varInfo.put("isParameter", true);
            varInfo.put("storage", param.getVariableStorage().toString());
            varInfo.put("ordinal", param.getOrdinal());
            varInfo.put("source", "database");
            varInfo.put("variableId", getStableVariableId(param));
            variables.add(varInfo);
        }

        // Add local variables from database
        for (Variable var : function.getAllVariables()) {
            if (var instanceof Parameter) {
                continue;
            }

            Map<String, Object> varInfo = new HashMap<>();
            varInfo.put("name", var.getName());
            String dataTypeName = var.getDataType().getName();
            varInfo.put("type", dataTypeName);
            varInfo.put("dataType", dataTypeName);
            varInfo.put("isParameter", false);
            varInfo.put("storage", var.getVariableStorage().toString());
            varInfo.put("firstUseOffset", var.getFirstUseOffset());
            varInfo.put("source", "database");
            varInfo.put("variableId", getStableVariableId(var));
            variables.add(varInfo);
        }

        // Add decompiler-generated variables from the provided HighFunction
        if (highFunc != null) {
            for (java.util.Iterator<ghidra.program.model.pcode.HighSymbol> iter =
                    highFunc.getLocalSymbolMap().getSymbols(); iter.hasNext(); ) {

                ghidra.program.model.pcode.HighSymbol highSymbol = iter.next();

                boolean alreadyAdded = false;
                for (Map<String, Object> var : variables) {
                    if (var.get("name").equals(highSymbol.getName())) {
                        alreadyAdded = true;
                        break;
                    }
                }

                if (!alreadyAdded) {
                    Map<String, Object> varInfo = new HashMap<>();
                    varInfo.put("name", highSymbol.getName());
                    String dataTypeName = highSymbol.getDataType() != null ?
                        highSymbol.getDataType().getName() : "unknown";
                    varInfo.put("type", dataTypeName);
                    varInfo.put("dataType", dataTypeName);
                    varInfo.put("isParameter", highSymbol.isParameter());
                    varInfo.put("storage", highSymbol.getStorage() != null ?
                        highSymbol.getStorage().toString() : "unknown");
                    varInfo.put("source", "decompiler");
                    varInfo.put("variableId", getStableVariableId(highSymbol));

                    if (highSymbol.getPCAddress() != null) {
                        varInfo.put("pcAddress", highSymbol.getPCAddress().toString());
                    }

                    variables.add(varInfo);
                }
            }
        }

        return variables;
    }

    /**
     * Gets information about variables in a function, including decompiler variables.
     * @param function The function to get variables from.
     * @return A list of maps containing information about each variable.
     */
    public static List<Map<String, Object>> getFunctionVariables(Function function) {
        List<Map<String, Object>> variables = new ArrayList<>();

        if (function == null) {
            return variables;
        }

        // Add parameters
        for (Parameter param : function.getParameters()) {
            Map<String, Object> varInfo = new HashMap<>();
            varInfo.put("name", param.getName());
            String dataTypeName = param.getDataType().getName();
            varInfo.put("type", dataTypeName);
            varInfo.put("dataType", dataTypeName);
            varInfo.put("isParameter", true);
            varInfo.put("storage", param.getVariableStorage().toString());
            varInfo.put("ordinal", param.getOrdinal());
            varInfo.put("source", "database");
            varInfo.put("variableId", getStableVariableId(param));
            variables.add(varInfo);
        }

        // Add local variables from database
        for (Variable var : function.getAllVariables()) {
            if (var instanceof Parameter) {
                continue; // Skip parameters, already added
            }

            Map<String, Object> varInfo = new HashMap<>();
            varInfo.put("name", var.getName());
            String dataTypeName = var.getDataType().getName();
            varInfo.put("type", dataTypeName);
            varInfo.put("dataType", dataTypeName);
            varInfo.put("isParameter", false);
            varInfo.put("storage", var.getVariableStorage().toString());
            varInfo.put("firstUseOffset", var.getFirstUseOffset());
            varInfo.put("source", "database");
            varInfo.put("variableId", getStableVariableId(var));
            variables.add(varInfo);
        }

        // Add decompiler-generated variables
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.openProgram(function.getProgram());
            DecompileResults results = decompiler.decompileFunction(function, 30, TaskMonitor.DUMMY);

            if (results.decompileCompleted()) {
                HighFunction highFunc = results.getHighFunction();
                if (highFunc != null) {
                    // Iterate over local variables from decompiler
                    for (java.util.Iterator<ghidra.program.model.pcode.HighSymbol> iter =
                            highFunc.getLocalSymbolMap().getSymbols(); iter.hasNext(); ) {

                        ghidra.program.model.pcode.HighSymbol highSymbol = iter.next();

                        // Skip if this is already a tracked variable
                        boolean alreadyAdded = false;
                        for (Map<String, Object> var : variables) {
                            if (var.get("name").equals(highSymbol.getName())) {
                                alreadyAdded = true;
                                break;
                            }
                        }

                        if (!alreadyAdded) {
                            Map<String, Object> varInfo = new HashMap<>();
                            varInfo.put("name", highSymbol.getName());
                            String dataTypeName = highSymbol.getDataType() != null ?
                                highSymbol.getDataType().getName() : "unknown";
                            varInfo.put("type", dataTypeName);
                            varInfo.put("dataType", dataTypeName);
                            varInfo.put("isParameter", highSymbol.isParameter());
                            varInfo.put("storage", highSymbol.getStorage() != null ?
                                highSymbol.getStorage().toString() : "unknown");
                            varInfo.put("source", "decompiler");
                            varInfo.put("variableId", getStableVariableId(highSymbol));

                            // Add PC address if available
                            if (highSymbol.getPCAddress() != null) {
                                varInfo.put("pcAddress", highSymbol.getPCAddress().toString());
                            }

                            variables.add(varInfo);
                        }
                    }
                }
            }
        }
        catch (Exception e) {
            Msg.error(GhidraUtil.class, "Error analyzing decompiler variables", e);
        }
        finally {
            decompiler.dispose();
        }

        return variables;
    }

    public static String getStableVariableId(Variable variable) {
        if (variable == null) {
            return null;
        }

        Symbol symbol = variable.getSymbol();
        if (symbol != null) {
            return DB_VARIABLE_ID_PREFIX + symbol.getID();
        }

        if (variable instanceof Parameter) {
            return PARAMETER_VARIABLE_ID_PREFIX + ((Parameter) variable).getOrdinal();
        }

        return LOCAL_VARIABLE_ID_PREFIX + variable.getVariableStorage() + ":" + variable.getFirstUseOffset();
    }

    public static String getStableVariableId(HighSymbol highSymbol) {
        if (highSymbol == null) {
            return null;
        }

        Symbol symbol = highSymbol.getSymbol();
        if (symbol != null) {
            return DB_VARIABLE_ID_PREFIX + symbol.getID();
        }

        return DECOMPILER_VARIABLE_ID_PREFIX + highSymbol.getId();
    }

    /**
     * Applies a function signature to an existing function.
     * @param function The function to update
     * @param signatureStr The C-style function signature string
     * @return true if successful, false otherwise
     */
    public static boolean setFunctionSignature(Function function, String signatureStr) {
        return setFunctionSignatureDetailed(function, signatureStr).isSuccess();
    }

    /**
     * Applies a function signature to an existing function and preserves the parser/type-system error.
     *
     * @param function The function to update
     * @param signatureStr The C-style function signature string
     * @return Result object with success flag and actionable message
     */
    public static SignatureUpdateResult setFunctionSignatureDetailed(Function function, String signatureStr) {
        if (function == null || signatureStr == null || signatureStr.isEmpty()) {
            return SignatureUpdateResult.failure("Function and signature are required");
        }

        Program program = function.getProgram();
        if (program == null) {
            return SignatureUpdateResult.failure("Function is not attached to a program");
        }

        try {
            ghidra.app.util.parser.FunctionSignatureParser parser =
                new ghidra.app.util.parser.FunctionSignatureParser(
                    program.getDataTypeManager(), null);

            ghidra.program.model.data.FunctionDefinitionDataType functionDef =
                parser.parse(function.getSignature(), signatureStr);

            if (functionDef == null) {
                return SignatureUpdateResult.failure("Parser returned no function definition for signature: " + signatureStr);
            }

            ghidra.program.model.symbol.SourceType sourceType =
                ghidra.program.model.symbol.SourceType.USER_DEFINED;

            ghidra.program.model.data.ParameterDefinition[] paramDefs =
                functionDef.getArguments();

            try {
                ghidra.program.model.data.DataType returnType = functionDef.getReturnType();

                List<Variable> parameters = new ArrayList<>();
                if (paramDefs != null) {
                    for (int i = 0; i < paramDefs.length; i++) {
                        ghidra.program.model.data.ParameterDefinition paramDef = paramDefs[i];
                        String name = paramDef.getName();
                        if (name == null || name.isBlank()) {
                            name = "param_" + i;
                        }

                        ghidra.program.model.data.DataType dataType = paramDef.getDataType();
                        if (dataType == null) {
                            return SignatureUpdateResult.failure("Parameter '" + name + "' is missing a data type");
                        }

                        parameters.add(new ParameterImpl(name, dataType, program));
                    }
                }

                function.setReturnType(returnType, sourceType);

                String callingConvention = functionDef.getCallingConventionName();
                if (callingConvention != null &&
                    !Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(callingConvention) &&
                    !Function.DEFAULT_CALLING_CONVENTION_STRING.equals(callingConvention)) {
                    function.setCallingConvention(callingConvention);
                }

                function.replaceParameters(
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    sourceType,
                    parameters.toArray(new Variable[0]));

                // Parsing "..." does not make replaceParameters set this flag.
                // A later fixed-argument signature must clear it again as well.
                function.setVarArgs(functionDef.hasVarArgs());

                return SignatureUpdateResult.success("Signature updated successfully");
            } catch (Exception e) {
                ghidra.util.Msg.error(GhidraUtil.class,
                    "Error setting function parameters: " + e.getMessage(), e);
                return SignatureUpdateResult.failure(
                    "Type-system rejected signature: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
        catch (Exception e) {
            ghidra.util.Msg.error(GhidraUtil.class,
                "Error setting function signature: " + e.getMessage(), e);
            return SignatureUpdateResult.failure(
                "Signature parser rejected input: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }
}
