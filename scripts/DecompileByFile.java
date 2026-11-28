// DecompileByFile.java — decompile every function that references a given source
// file string (e.g. "driver-avalon12.c"), i.e. the whole driver TU. Useful to
// then grep the recovered C for struct-field offsets.
//
// Usage: -postScript DecompileByFile.java <out.txt> <file-substring> [maxFuncs]

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;

public class DecompileByFile extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "/tmp/byfile.txt";
        String needle = args.length > 1 ? args[1] : "driver-avalon12.c";
        int maxFuncs = args.length > 2 ? Integer.parseInt(args[2]) : 200;

        FunctionManager fm = currentProgram.getFunctionManager();
        Map<Long, Function> funcs = new LinkedHashMap<>();

        DataIterator dt = currentProgram.getListing().getDefinedData(true);
        while (dt.hasNext()) {
            Data d = dt.next();
            if (d == null || d.getValue() == null) {
                continue;
            }
            String s = d.getValue().toString();
            if (s.length() > 400 || !s.contains(needle)) {
                continue;
            }
            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(d.getAddress());
            while (ri.hasNext()) {
                Reference r = ri.next();
                Function f = fm.getFunctionContaining(r.getFromAddress());
                if (f != null) {
                    funcs.put(f.getEntryPoint().getOffset(), f);
                }
            }
        }

        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.toggleSyntaxTree(false);
        di.openProgram(currentProgram);

        PrintWriter w = new PrintWriter(new FileWriter(outPath));
        w.println("// functions referencing \"" + needle + "\": " + funcs.size());
        int done = 0, failed = 0;
        for (Function f : funcs.values()) {
            if (done >= maxFuncs) {
                break;
            }
            w.println();
            w.println("################################################################");
            w.println("// FUNC " + f.getName() + " @ " + f.getEntryPoint()
                    + " size=" + f.getBody().getNumAddresses());
            DecompileResults res = di.decompileFunction(f, 90, new ConsoleTaskMonitor());
            if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
                w.println(res.getDecompiledFunction().getC());
                done++;
            } else {
                w.println("// decompile failed: " + res.getErrorMessage());
                failed++;
            }
        }
        w.close();
        di.dispose();
        println("DecompileByFile: wrote " + outPath + " funcs=" + funcs.size()
                + " decompiled=" + done + " failed=" + failed);
    }
}
