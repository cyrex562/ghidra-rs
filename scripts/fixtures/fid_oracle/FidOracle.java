// Ghidra headless post-script: prints what stock Ghidra's Function ID classes answer for the
// shipped .fidbf databases, as the parity expectations for ghidra-rs
// (ghidra-rs/tests/fixtures/fid/fid-oracle.tsv, see README.md and gen_fid_oracle.sh).
//
// Usage (script argument): FidOracle.java <output.tsv>
//
// Every line is TAB separated and starts with a record kind:
//   FILE         name  isInstalled  isActive
//   LIBRARY      file  id  family  version  variant  ghidraVersion  languageId  languageVersion
//                languageMinorVersion  compilerSpecs  sourceLanguages     ("-" for a null)
//   CANPROCESS   file  languageId  compilerSpecId  result                  (FidFile.canProcess)
//   QUERY        kind  argument  resultCount          (starts a query; its FUNC lines follow)
//   FUNC         id  name  fullHash  specificHash  codeUnitSize  specificHashAdditionalSize  flags
//                entryPoint  domainPath  libraryFamily  libraryVersion  libraryVariant
//   HASHAT       argument  result                    (findFullHashValueAtOrAfter, "null" for none)
// Hashes and entry points are lowercase hex of the 64-bit pattern; flags is
// hasTerminator,autoPass,autoFail,forceSpecific,forceRelation as five 0/1 characters.
//
// @category ghidra-rs

import java.io.File;
import java.io.PrintWriter;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;
import ghidra.framework.Application;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;

public class FidOracle extends GhidraScript {
	private static final String QUERIED_FILE = "vs2019_x64.fidbf";
	private static final String[] NAMES = { "snprintf", "vsnprintf", "_vfprintf_l", "memcpy", "strlen",
		"free", "malloc", "__security_check_cookie", "_initterm", "atexit" };
	private static final String[] SUBSTRINGS = { "_vfprintf_l", "vsnprintf" };
	private static final String[][] PROGRAMS = { { "x86:LE:64:default", "windows" },
		{ "x86:LE:64:default", "gcc" }, { "x86:LE:32:default", "windows" },
		{ "x86:LE:32:default", "gcc" }, { "ARM:LE:32:v8", "default" } };

	private PrintWriter out;

	private static String hex(long v) {
		return Long.toHexString(v);
	}

	private static String orDash(String s) {
		return s == null ? "-" : s;
	}

	private void func(FunctionRecord f, FidDB db) {
		LibraryRecord lib = db.getLibraryForFunction(f);
		String flags = (f.hasTerminator() ? "1" : "0") + (f.autoPass() ? "1" : "0") +
			(f.autoFail() ? "1" : "0") + (f.isForceSpecific() ? "1" : "0") +
			(f.isForceRelation() ? "1" : "0");
		out.println(String.join("\t", "FUNC", Long.toString(f.getID()), f.getName(),
			hex(f.getFullHash()), hex(f.getSpecificHash()), Short.toString(f.getCodeUnitSize()),
			Byte.toString(f.getSpecificHashAdditionalSize()), flags, hex(f.getEntryPoint()),
			f.getDomainPath(), lib.getLibraryFamilyName(), lib.getLibraryVersion(),
			lib.getLibraryVariant()));
	}

	private void query(String kind, String arg, List<FunctionRecord> list, FidDB db) {
		out.println(String.join("\t", "QUERY", kind, arg, Integer.toString(list.size())));
		for (FunctionRecord f : list) {
			func(f, db);
		}
	}

	private List<FunctionRecord> listOf(FunctionRecord f) {
		List<FunctionRecord> list = new ArrayList<>();
		if (f != null) {
			list.add(f);
		}
		return list;
	}

	@Override
	protected void run() throws Exception {
		File outFile = new File(getScriptArgs()[0]);
		out = new PrintWriter(outFile, "UTF-8");
		out.println("# ghidra " + Application.getApplicationVersion());
		List<FidFile> files = FidFileManager.getInstance().getFidFiles();
		for (FidFile file : files) {
			out.println(String.join("\t", "FILE", file.getName(), "" + file.isInstalled(),
				"" + file.isActive()));
			try (FidDB db = file.getFidDB(false)) {
				for (LibraryRecord lib : db.getAllLibraries()) {
					out.println(String.join("\t", "LIBRARY", file.getName(),
						Long.toString(lib.getLibraryID()), lib.getLibraryFamilyName(),
						lib.getLibraryVersion(), lib.getLibraryVariant(), lib.getGhidraVersion(),
						lib.getGhidraLanguageID().getIdAsString(),
						Integer.toString(lib.getGhidraLanguageVersion()),
						Integer.toString(lib.getGhidraLanguageMinorVersion()),
						orDash(lib.getGhidraCompilerSpecID()),
						orDash(lib.getGhidraSourceLanguageID())));
				}
			}
			for (String[] p : PROGRAMS) {
				FidProgramID id =
					new FidProgramID(new LanguageID(p[0]), new CompilerSpecID(p[1]), null);
				out.println(String.join("\t", "CANPROCESS", file.getName(), p[0], p[1],
					"" + file.canProcess(id)));
			}
		}
		FidFile queried = null;
		for (FidFile file : files) {
			if (file.getName().equals(QUERIED_FILE)) {
				queried = file;
			}
		}
		try (FidDB db = queried.getFidDB(false)) {
			List<FunctionRecord> picked = new ArrayList<>();
			for (String name : NAMES) {
				for (LibraryRecord lib : db.getAllLibraries()) {
					List<FunctionRecord> list = db.findFunctionsByLibraryAndName(lib, name);
					query("LIBRARY_AND_NAME", lib.getLibraryID() + "|" + name, list, db);
					if (!list.isEmpty() && picked.size() < 24) {
						picked.add(list.get(0));
					}
				}
			}
			for (String s : SUBSTRINGS) {
				query("NAME_SUBSTRING", s, db.findFunctionsByNameSubstring(s), db);
			}
			Set<Long> seenFull = new LinkedHashSet<>();
			Set<Long> seenSpecific = new LinkedHashSet<>();
			for (FunctionRecord f : picked) {
				if (seenFull.add(f.getFullHash())) {
					query("FULL_HASH", hex(f.getFullHash()),
						db.findFunctionsByFullHash(f.getFullHash()), db);
				}
				if (seenSpecific.add(f.getSpecificHash())) {
					query("SPECIFIC_HASH", hex(f.getSpecificHash()),
						db.findFunctionsBySpecificHash(f.getSpecificHash()), db);
				}
				query("ID", Long.toString(f.getID()), listOf(db.getFunctionByID(f.getID())), db);
			}
			query("ID", "0", listOf(db.getFunctionByID(0)), db);
			query("FULL_HASH", "0", db.findFunctionsByFullHash(0), db);
			query("DOMAIN_PATH_SUBSTRING", "libxml2_a.lib/int.a.msvc/HTMLparser.obj",
				db.findFunctionsByDomainPathSubstring("libxml2_a.lib/int.a.msvc/HTMLparser.obj"), db);
			List<Long> probeList = new ArrayList<>(
				List.of(Long.MIN_VALUE, -1L, 0L, 1L, Long.MAX_VALUE));
			for (Long full : seenFull) {
				probeList.add(full);
				probeList.add(full + 1);
				probeList.add(full - 1);
			}
			for (long p : probeList) {
				Long r = db.findFullHashValueAtOrAfter(p);
				out.println(String.join("\t", "HASHAT", hex(p), r == null ? "null" : hex(r)));
			}
		}
		out.close();
	}
}
