// DumpAnalysis.java — xrefs, callers/callees and decompiled C for selected functions.
//
// Usage (analyzeHeadless):
//   -process -noanalysis -scriptPath <dir> -postScript DumpAnalysis.java <out.txt> <names-csv> <strregex-csv>
//
// names-csv : exact function names to dump (decompiled C + callers + callees + data refs)
// strregex-csv : regexes matched against defined strings; prints xref -> containing function

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class DumpAnalysis extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "/tmp/dump.txt";
        String[] names = args.length > 1 && !args[1].isEmpty() ? args[1].split(",") : new String[0];
        String[] patterns = args.length > 2 && !args[2].isEmpty() ? args[2].split(",") : new String[0];
        int maxDecomp = args.length > 3 ? Integer.parseInt(args[3]) : 40;

        FunctionManager fm = currentProgram.getFunctionManager();
        PrintWriter w = new PrintWriter(new FileWriter(outPath));

        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.toggleSyntaxTree(true);
        di.openProgram(currentProgram);

        int decompCount = 0;

        for (String name : names) {
            List<Function> matches = new ArrayList<>();
            for (Function f : fm.getFunctions(true)) {
                if (f.getName().equals(name)) {
                    matches.add(f);
                }
            }
            if (matches.isEmpty()) {
                w.println("=== FUNC " + name + " : NOT FOUND ===");
                continue;
            }
            for (Function f : matches) {
                w.println("################################################################");
                w.println("=== FUNC " + f.getName() + " @ " + f.getEntryPoint() + " size=" + f.getBody().getNumAddresses() + " ===");
                w.println("signature: " + f.getPrototypeString(false, false));
                w.println("-- callers --");
                for (Function c : f.getCallingFunctions(new ConsoleTaskMonitor())) {
                    w.println("  " + c.getName() + " @ " + c.getEntryPoint());
                }
                w.println("-- callees --");
                for (Function c : f.getCalledFunctions(new ConsoleTaskMonitor())) {
                    w.println("  " + c.getName() + " @ " + c.getEntryPoint());
                }
                w.println("-- data/code refs TO entry (callback assignment sites) --");
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
                for (Reference r : refs) {
                    Function cf = fm.getFunctionContaining(r.getFromAddress());
                    w.println("  " + r.getReferenceType() + " from " + r.getFromAddress() + " in "
                            + (cf != null ? cf.getName() + " @ " + cf.getEntryPoint() : "?"));
                }
                if (decompCount < maxDecomp) {
                    DecompileResults res = di.decompileFunction(f, 90, new ConsoleTaskMonitor());
                    w.println("-- decompiled C --");
                    if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        w.println(res.getDecompiledFunction().getC());
                    } else {
                        w.println("decompile failed: " + res.getErrorMessage());
                    }
                    decompCount++;
                } else {
                    w.println("-- decompiled C: SKIPPED (limit) --");
                }
            }
        }

        for (String pat : patterns) {
            Pattern re = Pattern.compile(pat, Pattern.CASE_INSENSITIVE);
            w.println("################################################################");
            w.println("=== STRINGS matching /" + pat + "/ ===");
            DataIterator dt = currentProgram.getListing().getDefinedData(true);
            while (dt.hasNext()) {
                Data d = dt.next();
                if (d == null || d.getValue() == null) {
                    continue;
                }
                String s = d.getValue().toString();
                if (s.length() > 300 || !re.matcher(s).find()) {
                    continue;
                }
                w.println("-- \"" + s.replace("\n", "\\n").replace("\r", "") + "\" @ " + d.getAddress());
                ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(d.getAddress());
                for (Reference r : ri) {
                    Function cf = fm.getFunctionContaining(r.getFromAddress());
                    w.println("     xref " + r.getFromAddress() + " in "
                            + (cf != null ? cf.getName() + " @ " + cf.getEntryPoint() : "?")
                            + " type=" + r.getReferenceType());
                }
            }
        }

        w.close();
        di.dispose();
        println("DumpAnalysis: wrote " + outPath + " (functions=" + names.length + ", pops=" + patterns.length + ")");
    }
}
