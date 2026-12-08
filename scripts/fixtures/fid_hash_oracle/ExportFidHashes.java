// Ghidra headless post-script: exports the Function ID hash of every function of the current
// program, for the ghidra-rs Function ID hasher parity goldens (see README.md).
//
// Usage (script argument):
//   ExportFidHashes.java <hashes.tsv>
//
// hashes.tsv columns:  entry  status  code_unit_size  full_hash  specific_hash_additional_size  specific_hash
//   entry   Address.toString() lowercased (no "0x"; Ghidra zero-pads to the space's address size).
//   status  "hashed" when FidService.hashFunction returned a FidHashQuad, "rejected" when it returned
//           null (the function has fewer than FidService.SHORT_HASH_CODE_UNIT_LENGTH code units).
//   For a rejected function the four hash columns are empty.
//   code_unit_size                  FidHashQuad.getCodeUnitSize() (signed decimal)
//   full_hash, specific_hash        FidHashQuad.getFullHash() / getSpecificHash(), 16 lowercase hex digits
//                                   (the unsigned view of the 64-bit hash)
//   specific_hash_additional_size   FidHashQuad.getSpecificHashAdditionalSize() (signed decimal)
// One row per function of the program's function manager, in entry order, external functions excluded
// (they have no body to hash). The file starts with a "# ghidra <version>" comment line.
//
// @category ghidra-rs

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.hash.FidHashQuad;
import ghidra.feature.fid.service.FidService;
import ghidra.framework.Application;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportFidHashes extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new IllegalArgumentException("usage: ExportFidHashes.java <hashes.tsv>");
		}
		FidService service = new FidService();
		try (PrintWriter out = new PrintWriter(new File(args[0]), "UTF-8")) {
			out.print("# ghidra " + Application.getApplicationVersion() + " " + currentProgram.getName() + "\n");
			out.print("# entry\tstatus\tcode_unit_size\tfull_hash\tspecific_hash_additional_size\tspecific_hash\n");
			FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
			for (Function function : functions) {
				String entry = function.getEntryPoint().toString().toLowerCase();
				FidHashQuad quad = service.hashFunction(function);
				if (quad == null) {
					out.print(entry + "\trejected\t\t\t\t\n");
					continue;
				}
				out.print(entry + "\thashed\t" + quad.getCodeUnitSize() + "\t" +
					String.format("%016x", quad.getFullHash()) + "\t" +
					quad.getSpecificHashAdditionalSize() + "\t" +
					String.format("%016x", quad.getSpecificHash()) + "\n");
			}
		}
	}
}
