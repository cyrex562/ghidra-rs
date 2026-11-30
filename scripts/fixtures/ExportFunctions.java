// Ghidra headless post-script: exports the functions and call/jump references of the current
// program as two TSV files, for the ghidra-rs parity goldens (see gen_golden.sh).
//
// Usage (script arguments):  ExportFunctions.java <functions.tsv> <calls.tsv>
//
// functions.tsv columns:  entry  name  is_thunk  thunk_target  no_return  body
//   entry / thunk_target  Address.toString() lowercased (no "0x"; Ghidra zero-pads to the space's
//                         address size, e.g. 00401136); thunk_target is empty for non-thunks.
//   is_thunk / no_return  "true" / "false"
//   body                  address ranges "start-end" (inclusive), sorted, joined by ","
// calls.tsv columns:      from  to  type
//   one row per reference whose type isCall() or isJump() (type is the RefType name, e.g.
//   UNCONDITIONAL_CALL, COMPUTED_CALL, UNCONDITIONAL_JUMP, CONDITIONAL_JUMP), sorted by (from, to).
// Both files start with a "# ghidra <version>" comment line.
//
// @category ghidra-rs

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class ExportFunctions extends GhidraScript {

    private static String addr(Address a) {
        return a.toString().toLowerCase();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: ExportFunctions.java <functions.tsv> <calls.tsv>");
        }
        String header = "# ghidra " + Application.getApplicationVersion() + " "
            + currentProgram.getName();

        List<String> funcRows = new ArrayList<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            Function f = fit.next();
            Function target = f.isThunk() ? f.getThunkedFunction(false) : null;
            StringBuilder body = new StringBuilder();
            for (AddressRange r : f.getBody().getAddressRanges()) {
                if (body.length() > 0) {
                    body.append(',');
                }
                body.append(addr(r.getMinAddress())).append('-').append(addr(r.getMaxAddress()));
            }
            funcRows.add(String.join("\t", addr(f.getEntryPoint()), f.getName(),
                Boolean.toString(f.isThunk()), target == null ? "" : addr(target.getEntryPoint()),
                Boolean.toString(f.hasNoReturn()), body.toString()));
        }
        write(args[0], header, "entry\tname\tis_thunk\tthunk_target\tno_return\tbody", funcRows);

        List<String> refRows = new ArrayList<>();
        ReferenceIterator rit =
            currentProgram.getReferenceManager().getReferenceIterator(currentProgram.getMinAddress());
        while (rit.hasNext()) {
            Reference r = rit.next();
            if (r.getReferenceType().isCall() || r.getReferenceType().isJump()) {
                refRows.add(String.join("\t", addr(r.getFromAddress()), addr(r.getToAddress()),
                    r.getReferenceType().getName()));
            }
        }
        Collections.sort(refRows);
        write(args[1], header, "from\tto\ttype", refRows);
    }

    private static void write(String path, String header, String columns, List<String> rows)
            throws Exception {
        try (PrintWriter w = new PrintWriter(new File(path), "UTF-8")) {
            w.print(header + "\n");
            w.print("# " + columns + "\n");
            for (String row : rows) {
                w.print(row + "\n");
            }
        }
    }
}
