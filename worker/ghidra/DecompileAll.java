// Ghidra Headless Script — Exports decompiled pseudo-C, stack frames, xrefs, call graph, strings, and globals as JSON.
// Invoked by jedi-worker.mjs:
//   analyzeHeadless <projDir> <projName> (-import <bin> | -process <bin> -noanalysis) -postScript DecompileAll.java <outJson> [targetFn]

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SourceType;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class DecompileAll extends GhidraScript {

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 32) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static void appendStringArray(StringBuilder sb, Iterable<String> items) {
        sb.append("[");
        boolean first = true;
        for (String item : items) {
            if (!first) sb.append(", ");
            sb.append("\"").append(jsonEscape(item)).append("\"");
            first = false;
        }
        sb.append("]");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Missing output JSON path argument.");
            return;
        }
        String outPath = args[0];
        String targetFn = args.length >= 2 ? args[1].trim() : "";
        String renameSpec = args.length >= 3 ? args[2].trim() : "";

        // Optional persistent symbol renames: "oldName=newName;old2=new2"
        java.util.List<String> renameLog = new ArrayList<>();
        if (!renameSpec.isEmpty()) {
            for (String pair : renameSpec.split(";")) {
                int eq = pair.indexOf('=');
                if (eq <= 0 || eq >= pair.length() - 1) continue;
                String oldName = pair.substring(0, eq).trim();
                String newName = pair.substring(eq + 1).trim();
                if (oldName.isEmpty() || newName.isEmpty()) continue;
                boolean applied = false;
                ghidra.program.model.symbol.SymbolTable st = currentProgram.getSymbolTable();
                for (Symbol sym : st.getSymbols(oldName)) {
                    try {
                        sym.setName(newName, SourceType.USER_DEFINED);
                        renameLog.add(oldName + "=" + newName);
                        applied = true;
                    } catch (Exception e) {
                        printerr("Rename failed " + oldName + " -> " + newName + ": " + e.getMessage());
                    }
                }
                if (applied) {
                    try {
                        currentProgram.save("Jedi symbol rename", monitor);
                    } catch (Throwable t) {
                        printerr("Program save warning: " + t.getMessage());
                    }
                }
            }
        }

        // Index defined strings for fast xref lookup
        Map<Address, String> stringMap = new HashMap<>();
        List<String> stringJsonEntries = new ArrayList<>();
        DataIterator dataIt = currentProgram.getListing().getDefinedData(true);
        while (dataIt.hasNext() && !monitor.isCancelled() && stringJsonEntries.size() < 200) {
            Data d = dataIt.next();
            if (d == null) continue;
            if (d.hasStringValue()) {
                Object val = d.getValue();
                if (val == null) continue;
                String sVal = val.toString().replace("\r", " ").replace("\n", "\\n");
                if (sVal.length() < 2) continue;
                if (sVal.length() > 200) sVal = sVal.substring(0, 200);
                Address addr = d.getAddress();
                stringMap.put(addr, sVal);
                int refCount = 0;
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(addr);
                while (refs.hasNext()) {
                    refs.next();
                    refCount++;
                }
                stringJsonEntries.add(
                    "    {\"address\": \"0x" + jsonEscape(addr.toString()) +
                    "\", \"value\": \"" + jsonEscape(sVal) +
                    "\", \"refCount\": " + refCount + "}"
                );
            }
        }

        // Index global data symbols (.data / .bss)
        List<String> globalJsonEntries = new ArrayList<>();
        SymbolIterator symIt = currentProgram.getSymbolTable().getAllSymbols(true);
        while (symIt.hasNext() && !monitor.isCancelled() && globalJsonEntries.size() < 150) {
            Symbol sym = symIt.next();
            if (sym == null || sym.isExternal() || sym.isDynamic()) continue;
            if (sym.getSymbolType() != SymbolType.LABEL) continue;
            Address addr = sym.getAddress();
            Data data = currentProgram.getListing().getDataAt(addr);
            if (data == null || data.hasStringValue()) continue;
            DataType dt = data.getDataType();
            globalJsonEntries.add(
                "    {\"name\": \"" + jsonEscape(sym.getName()) +
                "\", \"address\": \"0x" + jsonEscape(addr.toString()) +
                "\", \"size\": " + Math.max(0, data.getLength()) +
                ", \"dataType\": \"" + jsonEscape(dt != null ? dt.getName() : "undefined") + "\"}"
            );
        }

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        // Target may name an imported API (e.g. "CreateNamedPipeW"): there is
        // no decompilable function with that name, so resolve its callers via
        // references to the import thunk instead.
        Set<Address> targetImportAddrs = new LinkedHashSet<>();
        if (!targetFn.isEmpty()) {
            try {
                for (Symbol sym : currentProgram.getSymbolTable().getSymbols(targetFn)) {
                    if (sym != null) targetImportAddrs.add(sym.getAddress());
                }
            } catch (Exception ignored) {
                // fall through to name matching below
            }
        }

        List<Function> ordered = new ArrayList<>();
        List<Function> matchedTarget = new ArrayList<>();
        Set<Address> matchedEntries = new LinkedHashSet<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        long scanned = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Function fn = it.next();
            scanned++;
            if (fn.isExternal() || fn.isThunk()) continue;
            if (!targetFn.isEmpty() && (fn.getName().contains(targetFn) || fn.getEntryPoint().toString().equalsIgnoreCase(targetFn.replace("0x", "")))) {
                if (matchedEntries.add(fn.getEntryPoint())) matchedTarget.add(fn);
            } else {
                ordered.add(fn);
            }
            // Bugfix: the previous condition required >=8 matched targets even
            // when no target was given, so the whole function table (potentially
            // hundreds of thousands of entries) was collected before emitting.
            if (ordered.size() >= 80 && (targetFn.isEmpty() || !matchedTarget.isEmpty())) break;
            if (scanned > 50000) break;
        }
        if (!targetFn.isEmpty() && !targetImportAddrs.isEmpty()) {
            for (Address imp : targetImportAddrs) {
                if (monitor.isCancelled() || matchedTarget.size() >= 8) break;
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(imp);
                while (refs.hasNext() && matchedTarget.size() < 8 && !monitor.isCancelled()) {
                    Reference ref = refs.next();
                    if (ref == null) continue;
                    Function caller = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                    if (caller == null || caller.isExternal() || caller.isThunk()) continue;
                    if (matchedEntries.add(caller.getEntryPoint())) matchedTarget.add(caller);
                }
            }
        }
        // Incremental query: when a specific function is requested and found, only
        // decompile matching functions (keeps latency low on cached projects).
        if (!targetFn.isEmpty() && !matchedTarget.isEmpty()) {
            ordered = matchedTarget;
        }

        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"program\": \"").append(jsonEscape(currentProgram.getName())).append("\",\n");
        json.append("  \"language\": \"").append(jsonEscape(currentProgram.getLanguageID().toString())).append("\",\n");
        json.append("  \"executableFormat\": \"").append(jsonEscape(currentProgram.getExecutableFormat())).append("\",\n");
        json.append("  \"imageBase\": \"0x").append(jsonEscape(currentProgram.getImageBase().toString())).append("\",\n");
        json.append("  \"renamesApplied\": ");
        appendStringArray(json, renameLog);
        json.append(",\n");
        json.append("  \"functions\": [\n");

        int emitted = 0;
        for (Function fn : ordered) {
            if (emitted >= (targetFn.isEmpty() ? 32 : 4)) break;
            DecompileResults res = ifc.decompileFunction(fn, 20, monitor);
            if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
                continue;
            }
            String pseudoC = res.getDecompiledFunction().getC();
            if (pseudoC == null || pseudoC.isEmpty()) continue;
            if (pseudoC.length() > 16000) {
                pseudoC = pseudoC.substring(0, 16000) + "\n/* ... tronqué par Jedi Worker ... */";
            }

            // Stack frame variables & exact stack offsets
            List<String> stackEntries = new ArrayList<>();
            Parameter[] params = fn.getParameters();
            Set<String> paramNames = new LinkedHashSet<>();
            for (Parameter p : params) {
                paramNames.add(p.getName());
            }
            for (Variable v : fn.getAllVariables()) {
                if (v == null || !v.isStackVariable()) continue;
                DataType vdt = v.getDataType();
                stackEntries.add(
                    "        {\"name\": \"" + jsonEscape(v.getName()) +
                    "\", \"dataType\": \"" + jsonEscape(vdt != null ? vdt.getName() : "undefined") +
                    "\", \"stackOffset\": " + v.getStackOffset() +
                    ", \"size\": " + Math.max(0, v.getLength()) +
                    ", \"isParameter\": " + (paramNames.contains(v.getName()) ? "true" : "false") + "}"
                );
                if (stackEntries.size() >= 64) break;
            }

            // Call graph (callees & callers) + referenced strings
            Set<String> called = new LinkedHashSet<>();
            for (Function callee : fn.getCalledFunctions(monitor)) {
                called.add(callee.getName() + "@0x" + callee.getEntryPoint().toString());
                if (called.size() >= 48) break;
            }
            Set<String> callers = new LinkedHashSet<>();
            for (Function caller : fn.getCallingFunctions(monitor)) {
                callers.add(caller.getName() + "@0x" + caller.getEntryPoint().toString());
                if (callers.size() >= 48) break;
            }
            Set<String> refStrings = new LinkedHashSet<>();
            ReferenceIterator bodyRefs = currentProgram.getReferenceManager().getReferenceIterator(fn.getEntryPoint());
            while (bodyRefs.hasNext() && refStrings.size() < 40) {
                Reference r = bodyRefs.next();
                if (!fn.getBody().contains(r.getFromAddress())) {
                    if (r.getFromAddress().compareTo(fn.getBody().getMaxAddress()) > 0) break;
                    continue;
                }
                String sVal = stringMap.get(r.getToAddress());
                if (sVal != null) refStrings.add(sVal);
            }

            long fnSize = fn.getBody() != null ? fn.getBody().getNumAddresses() : 0;
            if (emitted > 0) json.append(",\n");
            json.append("    {\n");
            json.append("      \"name\": \"").append(jsonEscape(fn.getName())).append("\",\n");
            json.append("      \"address\": \"0x").append(jsonEscape(fn.getEntryPoint().toString())).append("\",\n");
            json.append("      \"signature\": \"").append(jsonEscape(fn.getSignature().getPrototypeString())).append("\",\n");
            json.append("      \"size\": ").append(fnSize).append(",\n");
            json.append("      \"stackFrame\": [\n").append(String.join(",\n", stackEntries)).append("\n      ],\n");
            json.append("      \"calledFunctions\": ");
            appendStringArray(json, called);
            json.append(",\n");
            json.append("      \"callers\": ");
            appendStringArray(json, callers);
            json.append(",\n");
            json.append("      \"referencedStrings\": ");
            appendStringArray(json, refStrings);
            json.append(",\n");
            json.append("      \"pseudoC\": \"").append(jsonEscape(pseudoC)).append("\"\n");
            json.append("    }");
            emitted++;
        }

        json.append("\n  ],\n");
        json.append("  \"strings\": [\n").append(String.join(",\n", stringJsonEntries)).append("\n  ],\n");
        json.append("  \"globals\": [\n").append(String.join(",\n", globalJsonEntries)).append("\n  ]\n");
        json.append("}\n");
        ifc.dispose();

        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            pw.write(json.toString());
        }
    }
}
