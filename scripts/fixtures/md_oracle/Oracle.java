import mdemangler.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class Oracle {
    static String unesc(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                char n = s.charAt(i + 1);
                if (n == 'u') { b.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16)); i += 5; }
                else if (n == '\\') { b.append('\\'); i++; }
                else throw new RuntimeException("bad esc");
            } else b.append(c);
        }
        return b.toString();
    }
    static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '\\') b.append("\\\\");
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }
    static String run(MDMang m, String mode, String mangled, boolean errRem) {
        final String[] res = new String[1];
        Thread t = new Thread(() -> res[0] = run0(m, mode, mangled, errRem));
        t.setDaemon(true);
        t.start();
        try { t.join(4000); } catch (InterruptedException e) { }
        return res[0] == null ? "HANG" : res[0];
    }
    static String run0(MDMang m, String mode, String mangled, boolean errRem) {
        try {
            m.setIsFunction(mode.equals("fn32"));
            m.setArchitectureSize(mode.equals("fn32") ? 32 : mode.equals("arch16") ? 16 : 64);
            m.setMangledSymbol(mangled);
            if (errRem) m.setErrorOnRemainingChars(true);
            MDParsableItem it;
            try { it = m.demangle(); } catch (MDException e) { it = null; }
            return it == null ? "" : it.toString();
        } catch (Throwable t) {
            return "EXC:" + t;
        }
    }
    static String[] runExtra(String mode, String mangled) {
        final String[][] res = new String[1][];
        Thread t = new Thread(() -> res[0] = runExtra0(mode, mangled));
        t.setDaemon(true);
        t.start();
        try { t.join(4000); } catch (InterruptedException e) { }
        return res[0] == null ? new String[] {"HANG", "HANG", "HANG", "HANG"} : res[0];
    }
    static String[] runExtra0(String mode, String mangled) {
        try {
            MDMangParseInfo pi = new MDMangParseInfo();
            String piOut = run0(pi, mode, mangled, true);
            String piInc = pi.getParseInfoIncremental();
            MDMangGenericize g = new MDMangGenericize();
            g.setIsFunction(mode.equals("fn32"));
            g.setArchitectureSize(mode.equals("fn32") ? 32 : mode.equals("arch16") ? 16 : 64);
            g.setMangledSymbol(mangled);
            g.setErrorOnRemainingChars(true);
            MDParsableItem it;
            try { it = g.demangle(); } catch (MDException e) { it = null; }
            String gOut = it == null ? "" : it.toString();
            String gSym = "";
            if (it != null) {
                gSym = g.getGenericSymbol();
                MDMang m2 = new MDMang();
                m2.setMangledSymbol(gSym);
                m2.setErrorOnRemainingChars(true);
                MDParsableItem it2;
                try { it2 = m2.demangle(); } catch (MDException e) { it2 = null; }
                if (it2 == null) gOut = "";
            }
            return new String[] {piOut, piInc, gOut, gSym};
        } catch (Throwable t) {
            String m = "EXC:" + t;
            return new String[] {m, m, m, m};
        }
    }
    public static void main(String[] a) throws Exception {
        List<String> lines = Files.readAllLines(Paths.get(a[0]), StandardCharsets.UTF_8);
        try (PrintWriter w = new PrintWriter(new OutputStreamWriter(new FileOutputStream(a[1]), StandardCharsets.UTF_8))) {
            for (String l : lines) {
                String[] p = l.split("\t", -1);
                String mode = p[1];
                String mangled = unesc(p[2]);
                String b = run(new MDMang(), mode, mangled, true);
                String g = run(new MDMangGhidra(), mode, mangled, true);
                String v15 = run(new MDMangVS2015(), mode, mangled, false);
                String v13 = run(new MDMangVS2013(), mode, mangled, false);
                String[] x = runExtra(mode, mangled);
                w.println(p[0] + "\t" + esc(b) + "\t" + esc(g) + "\t" + esc(v15) + "\t" + esc(v13) + "\t" + esc(x[0]) + "\t" + esc(x[1]) + "\t" + esc(x[2]) + "\t" + esc(x[3]));
            }
        }
    }
}
