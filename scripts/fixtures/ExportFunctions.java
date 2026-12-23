// Ghidra headless post-script: exports the functions and call/jump references of the current
// program as two TSV files, for the ghidra-rs parity goldens (see gen_golden.sh).
//
// Usage (script arguments):
//   ExportFunctions.java <functions.tsv> <calls.tsv> [<frames.tsv> [<signatures.tsv> [<data.tsv>]]]
//
// functions.tsv columns:  entry  name  is_thunk  thunk_target  no_return  body
//   entry / thunk_target  Address.toString() lowercased (no "0x"; Ghidra zero-pads to the space's
//                         address size, e.g. 00401136); thunk_target is empty for non-thunks.
//   is_thunk / no_return  "true" / "false"
//   body                  address ranges "start-end" (inclusive), sorted, joined by ","
// calls.tsv columns:      from  to  type
//   one row per reference whose type isCall() or isJump() (type is the RefType name, e.g.
//   UNCONDITIONAL_CALL, COMPUTED_CALL, UNCONDITIONAL_JUMP, CONDITIONAL_JUMP), sorted by (from, to).
// frames.tsv columns:     entry  calling_convention  stack_purge  local_size  stack_variables
//   one row per non-thunk, non-external function, in entry order. calling_convention is
//   getCallingConventionName(); stack_purge getStackPurgeSize(); local_size
//   getStackFrame().getLocalSize(); stack_variables the frame's stack variables as
//   "offset:length:name" (offset signed decimal), sorted by offset, joined by ",".
// signatures.tsv columns: entry  name  signature_source  prototype
//   one row per function including thunks and externals (externals keyed by their
//   external:<id> entry), in entry order; signature_source is getSignatureSource().name();
//   prototype is getSignature().getPrototypeString(true) (with calling convention).
// data.tsv columns:       address  length  data_type
//   one row per defined data item (Listing.getDefinedData, forward), data_type is
//   getDataType().getName() (e.g. "string", "pointer64", "dword", "TerminatedCString").
// A "{program}" in any path argument stands for the program's name (see gen_archive_golden.sh).
// All files start with a "# ghidra <version>" comment line.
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
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class ExportFunctions extends GhidraScript {

    private static String addr(Address a) {
        return a.toString().toLowerCase();
    }

    @Override
    protected void run() throws Exception {
        // (a copy: headless hands every script of a run the same array)
        String[] args = getScriptArgs().clone();
        // "{program}" in a path stands for the program's name, so one headless run that imports several
        // programs (an archive's members, `-recursive`) writes one set of files per program.
        for (int i = 0; i < args.length; i++) {
            args[i] = args[i].replace("{program}", currentProgram.getName());
        }
        if (args.length < 2 || args.length > 5) {
            throw new IllegalArgumentException("usage: ExportFunctions.java <functions.tsv> "
                + "<calls.tsv> [<frames.tsv> [<signatures.tsv> [<data.tsv>]]]");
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

        if (args.length >= 3) {
            List<String> frameRows = new ArrayList<>();
            FunctionIterator frames = currentProgram.getFunctionManager().getFunctions(true);
            while (frames.hasNext()) {
                Function f = frames.next();
                if (f.isThunk() || f.isExternal()) {
                    continue;
                }
                StackFrame frame = f.getStackFrame();
                List<Variable> vars = new ArrayList<>(List.of(frame.getStackVariables()));
                vars.sort((a, b) -> Integer.compare(a.getStackOffset(), b.getStackOffset()));
                StringBuilder sv = new StringBuilder();
                for (Variable v : vars) {
                    if (sv.length() > 0) {
                        sv.append(',');
                    }
                    sv.append(v.getStackOffset()).append(':').append(v.getLength()).append(':')
                        .append(v.getName());
                }
                frameRows.add(String.join("\t", addr(f.getEntryPoint()),
                    String.valueOf(f.getCallingConventionName()),
                    Integer.toString(f.getStackPurgeSize()), Integer.toString(frame.getLocalSize()),
                    sv.toString()));
            }
            write(args[2], header,
                "entry\tcalling_convention\tstack_purge\tlocal_size\tstack_variables", frameRows);
        }

        if (args.length >= 4) {
            List<String> sigRows = new ArrayList<>();
            List<Function> all = new ArrayList<>();
            currentProgram.getFunctionManager().getFunctions(true).forEach(all::add);
            currentProgram.getFunctionManager().getExternalFunctions().forEach(all::add);
            for (Function f : all) {
                sigRows.add(String.join("\t", addr(f.getEntryPoint()), f.getName(),
                    f.getSignatureSource().name(), f.getSignature().getPrototypeString(true)));
            }
            write(args[3], header, "entry\tname\tsignature_source\tprototype", sigRows);
        }

        if (args.length == 5) {
            List<String> dataRows = new ArrayList<>();
            DataIterator dit = currentProgram.getListing().getDefinedData(true);
            while (dit.hasNext()) {
                Data d = dit.next();
                dataRows.add(String.join("\t", addr(d.getAddress()), Integer.toString(d.getLength()),
                    d.getDataType().getName()));
            }
            write(args[4], header, "address\tlength\tdata_type", dataRows);
        }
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
