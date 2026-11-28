// FindOperands.java — find all instructions whose scalar operands equal the given
// values (useful for struct-field offsets: 0x4d74, 0x381c, ...). Prints the
// containing function, address, mnemonic and the instruction text.
//
// Usage: -postScript FindOperands.java <out.txt> <hex1,hex2,...>

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;

public class FindOperands extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "/tmp/operands.txt";
        String[] hexes = args.length > 1 ? args[1].split(",") : new String[0];

        Map<Long, String> targets = new LinkedHashMap<>();
        for (String h : hexes) {
            targets.put(Long.decode(h.trim()), h.trim());
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        PrintWriter w = new PrintWriter(new FileWriter(outPath));
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int hits = 0;
        while (it.hasNext()) {
            Instruction insn = it.next();
            Long hit = null;
            for (int i = 0; i < insn.getNumOperands(); i++) {
                Object[] objs = insn.getOpObjects(i);
                for (Object o : objs) {
                    if (o instanceof ghidra.program.model.scalar.Scalar) {
                        long v = ((ghidra.program.model.scalar.Scalar) o).getUnsignedValue();
                        if (targets.containsKey(v)) {
                            hit = v;
                        }
                    }
                }
            }
            if (hit == null) {
                continue;
            }
            hits++;
            Function f = fm.getFunctionContaining(insn.getAddress());
            w.println(String.format("%s  %-28s  %s", insn.getAddress(),
                    targets.get(hit), insn.toString()));
            w.println("     in " + (f != null ? f.getName() + " @ " + f.getEntryPoint() : "?"));
        }
        w.println("TOTAL_HITS " + hits);
        w.close();
        println("FindOperands: wrote " + outPath + " hits=" + hits);
    }
}
