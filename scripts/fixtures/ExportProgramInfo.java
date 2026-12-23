// Ghidra headless post-script: appends one row describing the current program to a TSV, for the archive-member goldens
// (see gen_archive_golden.sh). Under -recursive, stock Ghidra imports every member of a static library (.a / .lib) as its own
// program, so a run appends one row per member; the shell script sorts the rows.
//
// Usage (script argument):  ExportProgramInfo.java <members.tsv>
//
// members.tsv columns:  name  executable_format  language  compiler_spec  image_base
//   name              the program's name (the archive member's name; headless saves it as /<archive>/<member>)
//   executable_format Program.getExecutableFormat()
//   language          getLanguageID()
//   compiler_spec     getCompilerSpec().getCompilerSpecID()
//   image_base        Program.getImageBase(), lowercased, no "0x"
//
// @category ghidra-rs

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;

public class ExportProgramInfo extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: ExportProgramInfo.java <members.tsv>");
        }
        try (PrintWriter w = new PrintWriter(new FileWriter(new File(args[0]), true))) {
            w.print(String.join("\t", currentProgram.getName(),
                currentProgram.getExecutableFormat(), currentProgram.getLanguageID().toString(),
                currentProgram.getCompilerSpec().getCompilerSpecID().toString(),
                currentProgram.getImageBase().toString().toLowerCase()) + "\n");
        }
    }
}
