// Ghidra headless post-script: exports the rows the Symbol Table window shows for the current program (the
// default `NewSymbolFilter` of `SymbolTableModel`), for the ghidra-rs parity goldens (see gen_symbols_golden.sh).
//
// Usage (script arguments):
//   ExportSymbols.java <symbols.tsv | -> <counts.tsv>
//
// symbols.tsv columns:  name  location  type  namespace  source  ref_count  offcut_ref_count
//   one row per symbol of `SymbolTable.getDefinedSymbols()` that the default filter accepts (a label or a
//   function; not a label with a DEFAULT name), sorted by (location text, name, type, namespace, source).
//   location   `new AddressBasedLocation(program, address).toString()` (the Location column)
//   type       `SymbolUtilities.getSymbolTypeDisplayName(symbol)` (the Type column)
//   namespace  `symbol.getParentNamespace().getName(true)` (the Namespace column)
//   source     `symbol.getSource().getDisplayString()` (the Source column)
//   ref_count  `symbol.getReferenceCount()` (the Ref Count column)
//   offcut_ref_count  the Offcut Ref Count column's count (the destinations referenced inside the code unit
//              containing the address, other than the address itself)
//   "-" in place of the symbols file skips it.
// counts.tsv columns:   type  count
//   the rows' count by Type column text, sorted by type, then a "total" row.
// Both files start with a "# ghidra <version>" comment line.
//
// @category ghidra-rs

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.table.field.AddressBasedLocation;

public class ExportSymbols extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs().clone();
        for (int i = 0; i < args.length; i++) {
            args[i] = args[i].replace("{program}", currentProgram.getName());
        }
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: ExportSymbols.java <symbols.tsv | -> <counts.tsv>");
        }
        String header = "# ghidra " + Application.getApplicationVersion() + " " + currentProgram.getName();
        ReferenceManager refMgr = currentProgram.getReferenceManager();

        List<String> rows = new ArrayList<>();
        Map<String, Integer> counts = new TreeMap<>();
        SymbolIterator it = currentProgram.getSymbolTable().getDefinedSymbols();
        while (it.hasNext()) {
            Symbol s = it.next();
            SymbolType type = s.getSymbolType();
            boolean accepted = type == SymbolType.FUNCTION ||
                (type == SymbolType.LABEL && s.getSource() != SourceType.DEFAULT);
            if (!accepted) {
                continue;
            }
            String typeText = SymbolUtilities.getSymbolTypeDisplayName(s);
            counts.merge(typeText, 1, Integer::sum);
            Address address = s.getAddress();
            int offcut = 0;
            if (address.isMemoryAddress()) {
                CodeUnit cu = currentProgram.getListing().getCodeUnitContaining(address);
                if (cu != null) {
                    AddressSet set = new AddressSet(cu.getMinAddress(), cu.getMaxAddress());
                    set.deleteRange(address, address);
                    AddressIterator dest = refMgr.getReferenceDestinationIterator(set, true);
                    while (dest.hasNext()) {
                        dest.next();
                        offcut++;
                    }
                }
            }
            rows.add(String.join("\t", s.getName(),
                new AddressBasedLocation(currentProgram, address).toString(), typeText,
                s.getParentNamespace().getName(true), s.getSource().getDisplayString(),
                Integer.toString(s.getReferenceCount()), Integer.toString(offcut)));
        }
        Collections.sort(rows, (a, b) -> {
            String[] x = a.split("\t", -1);
            String[] y = b.split("\t", -1);
            int[] order = { 1, 0, 2, 3, 4 };
            for (int c : order) {
                int r = x[c].compareTo(y[c]);
                if (r != 0) {
                    return r;
                }
            }
            return 0;
        });
        if (!args[0].equals("-")) {
            write(args[0], header, "name\tlocation\ttype\tnamespace\tsource\tref_count\toffcut_ref_count", rows);
        }
        List<String> countRows = new ArrayList<>();
        int total = 0;
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            countRows.add(e.getKey() + "\t" + e.getValue());
            total += e.getValue();
        }
        countRows.add("total\t" + total);
        write(args[1], header, "type\tcount", countRows);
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
