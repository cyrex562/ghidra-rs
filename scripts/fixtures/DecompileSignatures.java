// Ghidra headless post-script: decompiles every non-thunk, non-external function of the current
// program with Ghidra's own decompiler and exports the prototype the decompiler derived from the
// data-flow (Decompiler Parameter ID), for the ghidra-rs parameter-recovery parity goldens (see
// gen_decompiler_golden.sh).
//
// Usage (script arguments):
//   DecompileSignatures.java <decompiler.tsv> [<c-output-dir> [options]]
//
// decompiler.tsv columns: entry  name  num_params  return_type  param_storage
//   one row per function, in entry order. entry is Address.toString() lowercased (as in the other
//   goldens); num_params and return_type come from HighFunction.getFunctionPrototype() (the return
//   type name is "void" when the decompiler found no return value); param_storage lists the
//   storage of each recovered parameter, "," separated ("RDI:8", "EDI:4", ...), empty for none.
//   A function the decompiler fails on has num_params "FAILED" and the error message as return_type.
// The file starts with a "# ghidra <version>" comment line.
//
// With a second argument, the C text the decompiler prints for each function
// (DecompileResults.getDecompiledFunction().getC(), the text of the decompiler window) is also written
// to <c-output-dir>/<entry>_<name>.c, with LF line ends. A third argument "options" sets the decompiler up with
// DecompileOptions' defaults, as the decompiler window does; without it the interface sends no options at all.
//
// @category ghidra-rs

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;

public class DecompileSignatures extends GhidraScript {
    @Override
    protected void run() throws Exception {
        // (a copy: headless hands every script of a run the same array)
        String[] args = getScriptArgs().clone();
        // "{program}" in a path stands for the program's name (see ExportFunctions.java).
        for (int i = 0; i < args.length; i++) {
            args[i] = args[i].replace("{program}", currentProgram.getName());
        }
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: DecompileSignatures.java <decompiler.tsv> [<c-output-dir>]");
        }
        File cDir = args.length > 1 ? new File(args[1]) : null;
        if (cDir != null) {
            cDir.mkdirs();
        }
        try (PrintWriter w = new PrintWriter(new File(args[0]), "UTF-8")) {
            w.println("# ghidra " + Application.getApplicationVersion() + " " + currentProgram.getName());
            w.println("# entry\tname\tnum_params\treturn_type\tparam_storage");
            DecompInterface ifc = new DecompInterface();
            if (args.length > 2 && args[2].equals("options")) {
                // The decompiler window's options (DecompileOptions' defaults, e.g. read-only memory propagates
                // as constants). Without setOptions the decompiler runs on its own built-in defaults.
                ifc.setOptions(new DecompileOptions());
            }
            ifc.openProgram(currentProgram);
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                Function f = it.next();
                if (f.isThunk() || f.isExternal()) {
                    continue;
                }
                String entry = f.getEntryPoint().toString().toLowerCase();
                DecompileResults res = ifc.decompileFunction(f, 60, monitor);
                HighFunction hf = res.getHighFunction();
                if (hf == null) {
                    w.println(entry + "\t" + f.getName() + "\tFAILED\t" + res.getErrorMessage());
                    continue;
                }
                if (cDir != null && res.getDecompiledFunction() != null) {
                    String safe = f.getName().replaceAll("[^A-Za-z0-9_.]", "_");
                    // A program whose default space is not "ram" prints `ram:010016ac`; ':' is not a file name character.
                    File out = new File(cDir, entry.substring(entry.indexOf(':') + 1) + "_" + safe + ".c");
                    try (PrintWriter cw = new PrintWriter(out, "UTF-8")) {
                        cw.print(res.getDecompiledFunction().getC().replace("\r\n", "\n"));
                    }
                }
                LocalSymbolMap locals = hf.getLocalSymbolMap();
                List<String> storage = new ArrayList<>();
                for (int i = 0; i < locals.getNumParams(); i++) {
                    HighSymbol sym = locals.getParamSymbol(i);
                    storage.add(sym.getStorage().toString());
                }
                String ret = hf.getFunctionPrototype().getReturnType().getName();
                w.println(entry + "\t" + f.getName() + "\t" + hf.getFunctionPrototype().getNumParams() + "\t" + ret
                    + "\t" + String.join(",", storage));
            }
        }
    }
}
