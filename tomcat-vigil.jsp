<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ page import="java.io.*,java.util.*,java.text.*,java.lang.reflect.*,java.lang.management.*" %>
<%!
    // ============================================================
    // HTML utilities
    // ============================================================
    private String escapeHtml(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if      (c == '&')  sb.append("&amp;");
            else if (c == '<')  sb.append("&lt;");
            else if (c == '>')  sb.append("&gt;");
            else if (c == '"')  sb.append("&quot;");
            else                sb.append(c);
        }
        return sb.toString();
    }

    private String highlightAndEscape(String text, String term) {
        if (text == null) return "";
        if (term == null || term.isEmpty()) return escapeHtml(text);
        StringBuilder sb = new StringBuilder();
        String lowerText = text.toLowerCase();
        String lowerTerm = term.toLowerCase();
        int termLen = term.length();
        int pos = 0, idx;
        while ((idx = lowerText.indexOf(lowerTerm, pos)) >= 0) {
            sb.append(escapeHtml(text.substring(pos, idx)));
            sb.append("<mark>").append(escapeHtml(text.substring(idx, idx + termLen))).append("</mark>");
            pos = idx + termLen;
        }
        sb.append(escapeHtml(text.substring(pos)));
        return sb.toString();
    }

    /** Case-sensitive variant for literal search. */
    private String highlightAndEscapeCS(String text, String term) {
        if (text == null) return "";
        if (term == null || term.isEmpty()) return escapeHtml(text);
        StringBuilder sb = new StringBuilder();
        int termLen = term.length();
        int pos = 0, idx;
        while ((idx = text.indexOf(term, pos)) >= 0) {
            sb.append(escapeHtml(text.substring(pos, idx)));
            sb.append("<mark>").append(escapeHtml(text.substring(idx, idx + termLen))).append("</mark>");
            pos = idx + termLen;
        }
        sb.append(escapeHtml(text.substring(pos)));
        return sb.toString();
    }

    /** Highlight using a pre-compiled regex Pattern. */
    private String highlightAndEscapeRegex(String text, java.util.regex.Pattern pat) {
        if (text == null) return "";
        java.util.regex.Matcher m = pat.matcher(text);
        StringBuilder sb = new StringBuilder();
        int lastEnd = 0;
        while (m.find()) {
            if (m.start() == m.end()) { lastEnd = m.end() + 1; continue; } // skip empty matches to prevent infinite loops
            sb.append(escapeHtml(text.substring(lastEnd, m.start())));
            sb.append("<mark>").append(escapeHtml(m.group())).append("</mark>");
            lastEnd = m.end();
        }
        sb.append(escapeHtml(text.substring(lastEnd)));
        return sb.toString();
    }

    private String stripAnsi(String s) {
        if (s == null) return "";
        // 1. Full CSI sequences: ESC [ params letter  (e.g. \x1b[33m, \x1b[1;32m, \x1b[m)
        s = s.replaceAll("\u001B\\[[0-9;]*[A-Za-z]", "");
        // 2. Other residual ESC sequences: ESC + any char (ESC M, ESC c, etc.)
        s = s.replaceAll("\u001B.", "");
        // 3. Visible sequences without ESC: "[33m", "[0m" — ESC lost during file read
        s = s.replaceAll("\\[[0-9;]*m", "");
        return s;
    }

    // Sensitive key pattern — used to mask system properties and env vars.
    // Applied case-insensitively on the key name.
    private static final java.util.regex.Pattern SENSITIVE_KEY_PAT =
        java.util.regex.Pattern.compile(
            ".*(password|passwd|secret|token|key|pwd|apikey|api_key|" +
            "credential|cred|auth|jwt|bearer|cert|conn|dsn|" +
            "database_url|datasource|jdbc|aws_access|aws_secret|" +
            "private_key|catalina_opts|java_opts|db_pass|db_user).*",
            java.util.regex.Pattern.CASE_INSENSITIVE);

    private static final java.util.regex.Pattern LOG_LEVEL_PATTERN =
        java.util.regex.Pattern.compile(
            "(?<![\\w-])(FATAL|SEVERE|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)(?![\\w-])",
            java.util.regex.Pattern.CASE_INSENSITIVE);

    private String getLineClass(String line) {
        if (line == null) return "l-info";
        // 1. Stack traces → l-trace (highest priority)
        if (line.startsWith("\t") || line.matches("^\\s+at .*") || line.matches("^\\s+\\.\\.\\..*")) return "l-trace";
        // 2. Indented lines → multi-line continuation (JSON body, wrapped message) → l-info
        //    Valid log lines never start with a space.
        if (!line.isEmpty() && line.charAt(0) == ' ') return "l-info";
        String stripped = stripAnsi(line);
        // 3. Search log level in first 120 chars only (log header)
        //    to avoid matching "error"/"warn" inside the message body.
        String head = stripped.length() > 120 ? stripped.substring(0, 120) : stripped;
        java.util.regex.Matcher m = LOG_LEVEL_PATTERN.matcher(head);
        if (m.find()) {
            String lvl = m.group(1).toUpperCase();
            if (lvl.equals("FATAL")  || lvl.equals("SEVERE")) return "l-fatal";
            if (lvl.equals("ERROR"))                           return "l-error";
            if (lvl.startsWith("WARN"))                        return "l-warn";
            if (lvl.equals("DEBUG")  || lvl.equals("TRACE"))  return "l-debug";
        }
        // 4. Fallback: Java exception at line start ("NullPointerException: ...")
        String lower = stripped.toLowerCase();
        if (lower.matches("^[\\w\\.$]+exception.*") || lower.matches("^[\\w\\.$]+error:\\s.*")) return "l-error";
        return "l-info";
    }

    private List<String> readLog(File file, int numLines, String filter,
                                  java.util.regex.Pattern filterPat, boolean caseSensitive,
                                  int maxScanMB) throws IOException {
        LinkedList<String> result = new LinkedList<>();
        RandomAccessFile raf = null;
        boolean noFilter   = (filter == null || filter.isEmpty());
        String  lowerFilter = (!noFilter && filterPat == null && !caseSensitive) ? filter.toLowerCase() : "";
        try {
            raf = new RandomAccessFile(file, "r");
            long fileLen = raf.length();
            if (fileLen == 0) return new ArrayList<>();
            long scanBytes = Math.min(fileLen, (long) maxScanMB * 1024 * 1024);
            long startPos  = fileLen - scanBytes;
            raf.seek(startPos);
            if (startPos > 0) raf.readLine();
            long dataStart = raf.getFilePointer();
            int  dataLen   = Math.toIntExact(fileLen - dataStart);
            byte[] buf = new byte[dataLen];
            raf.readFully(buf);
            BufferedReader br = new BufferedReader(
                new InputStreamReader(new ByteArrayInputStream(buf), java.nio.charset.StandardCharsets.UTF_8));
            String line;
            while ((line = br.readLine()) != null) {
                boolean matches;
                if (noFilter) {
                    matches = true;
                } else {
                    // Filter on ANSI-stripped line so regex and exact searches
                    // are not polluted by color escape sequences.
                    String target = stripAnsi(line);
                    if (filterPat != null) {
                        matches = filterPat.matcher(target).find();
                    } else if (caseSensitive) {
                        matches = target.contains(filter);
                    } else {
                        matches = target.toLowerCase().contains(lowerFilter);
                    }
                }
                if (matches) {
                    result.add(line);
                    if (result.size() > numLines) result.removeFirst();
                }
            }
            try { br.close(); } catch (IOException ignore) {}
        } finally {
            if (raf != null) try { raf.close(); } catch (IOException ignore) {}
        }
        return new ArrayList<>(result);
    }

    // ============================================================
    // Tomcat internals access via reflection (no Tomcat imports)
    // ============================================================
    //
    // Pure reflection — no direct reference to Tomcat or javax/jakarta classes.
    // Compatible with Tomcat 7-10 (javax and jakarta namespaces).
    //
    // Java 17+ strong encapsulation: setAccessible() may throw
    // InaccessibleObjectException. catch(Exception) handles this gracefully
    // (sessionCount=-1, reload error). To re-enable reflection, add to CATALINA_OPTS:
    //   --add-opens=org.apache.catalina.core/org.apache.catalina.core=ALL-UNNAMED

    /**
     * Returns the StandardContext via reflection.
     * Path: ApplicationContextFacade.context -> ApplicationContext.context -> StandardContext
     */
    private Object getStandardContext(Object sc) {
        try {
            Field f1 = sc.getClass().getDeclaredField("context");
            f1.setAccessible(true);
            Object appCtx = f1.get(sc);
            Field f2 = appCtx.getClass().getDeclaredField("context");
            f2.setAccessible(true);
            return f2.get(appCtx);
        } catch (Exception e1) {
            // Fallback for some Tomcat versions
            try {
                Method m = sc.getClass().getMethod("getContext");
                return m.invoke(sc);
            } catch (Exception e2) {
                return null;
            }
        }
    }

    /**
     * Returns the list of webapps deployed on this Tomcat instance.
     * Each entry: String[] {contextPath, displayName, stateName}
     * Returns an empty list if reflection fails (Java 17+ modules, remote Tomcat).
     */
    private java.util.List<String[]> getDeployedWebapps(Object sc) {
        java.util.List<String[]> result = new java.util.ArrayList<>();
        try {
            Object stdCtx = getStandardContext(sc);
            if (stdCtx == null) return result;
            // StandardContext → parent = StandardHost
            Method getParent = stdCtx.getClass().getMethod("getParent");
            Object host = getParent.invoke(stdCtx);
            if (host == null) return result;
            // StandardHost → findChildren() → Container[]
            Method findChildren = host.getClass().getMethod("findChildren");
            Object[] children = (Object[]) findChildren.invoke(host);
            if (children == null) return result;
            for (Object child : children) {
                try {
                    String path = (String) child.getClass().getMethod("getPath").invoke(child);
                    String name = null;
                    try { name = (String) child.getClass().getMethod("getDisplayName").invoke(child); } catch (Exception ignore) {}
                    if (name == null || name.isEmpty()) name = path.isEmpty() ? "/" : path;
                    // État : getState() → LifecycleState enum, ou getStateName() en String
                    String state = "?";
                    try { state = String.valueOf(child.getClass().getMethod("getStateName").invoke(child)); } catch (Exception ignore) {} // State as String
                    result.add(new String[]{path.isEmpty() ? "/" : path, name, state});
                } catch (Exception ignore) {}
            }
        } catch (Exception ignore) {}
        return result;
    }

    /**
     * Triggers a webapp reload in a separate thread with a 500ms delay
     * to allow the HTTP response to be sent before the reload starts.
     * DELETES NO FILES. Equivalent to the Tomcat Manager "Reload" button.
     */
    private String triggerReload(final Object sc) {
        final Object stdCtx = getStandardContext(sc);
        if (stdCtx == null) {
            return "ERR:Cannot access Tomcat StandardContext (reflection failed). "
                 + "Check that SecurityManager is not active.";
        }
        Thread t = new Thread(new Runnable() {
            public void run() {
                try {
                    Thread.sleep(500);
                    Method reload = stdCtx.getClass().getMethod("reload");
                    reload.invoke(stdCtx);
                } catch (Exception e) {
                    // The thread may be interrupted by the reload itself — expected
                }
            }
        });
        t.setDaemon(true);
        t.setName("tomcat-vigil-reload");
        t.start();
        return "OK";
    }

    /**
     * Triggers a reload of a specific webapp identified by its context path.
     */
    private String triggerReloadByPath(final Object sc, final String targetPath) {
        try {
            Object stdCtx = getStandardContext(sc);
            if (stdCtx == null) {
                return "ERR:Cannot access Tomcat StandardContext (reflection failed). "
                     + "Check that SecurityManager is not active.";
            }
            Method getParent = stdCtx.getClass().getMethod("getParent");
            Object host = getParent.invoke(stdCtx);
            if (host == null) return "ERR:Cannot access Tomcat StandardHost.";
            Method findChildren = host.getClass().getMethod("findChildren");
            Object[] children = (Object[]) findChildren.invoke(host);
            if (children == null) return "ERR:No deployed webapps found.";
            Object targetCtx = null;
            for (Object child : children) {
                try {
                    String path = (String) child.getClass().getMethod("getPath").invoke(child);
                    if ((path.isEmpty() ? "/" : path).equals(targetPath)) {
                        targetCtx = child;
                        break;
                    }
                } catch (Exception ignore) {}
            }
            if (targetCtx == null) return "ERR:Webapp not found: " + targetPath;
            final Object ctx = targetCtx;
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try {
                        Thread.sleep(500);
                        Method reload = ctx.getClass().getMethod("reload");
                        reload.invoke(ctx);
                    } catch (Exception e) {}
                }
            });
            t.setDaemon(true);
            t.setName("tomcat-vigil-reload-" + targetPath);
            t.start();
            return "OK";
        } catch (Exception e) {
            return "ERR:" + e.getMessage();
        }
    }

    /** Returns the active HTTP session count (-1 if unavailable). */
    private int getSessionCount(Object sc) {
        try {
            Object stdCtx = getStandardContext(sc);
            if (stdCtx == null) return -1;
            Method getManager = stdCtx.getClass().getMethod("getManager");
            Object manager = getManager.invoke(stdCtx);
            if (manager == null) return -1;
            Method getActive = manager.getClass().getMethod("getActiveSessions");
            Object val = getActive.invoke(manager);
            return (val instanceof Integer) ? ((Integer) val).intValue() : -1;
        } catch (Exception e) {
            return -1;
        }
    }

    /**
     * Expires all sessions of a webapp identified by its context path.
     * Returns the count of expired sessions, or -1 on error.
     */
    private int expireSessionsByPath(Object sc, String targetPath) {
        int count = 0;
        try {
            Object stdCtx = getStandardContext(sc);
            if (stdCtx == null) return -1;
            Method getParent = stdCtx.getClass().getMethod("getParent");
            Object host = getParent.invoke(stdCtx);
            if (host == null) return -1;
            Method findChildren = host.getClass().getMethod("findChildren");
            Object[] children = (Object[]) findChildren.invoke(host);
            if (children == null) return -1;
            Object targetCtx = null;
            for (Object child : children) {
                try {
                    String path = (String) child.getClass().getMethod("getPath").invoke(child);
                    if ((path.isEmpty() ? "/" : path).equals(targetPath)) {
                        targetCtx = child;
                        break;
                    }
                } catch (Exception ignore) {}
            }
            if (targetCtx == null) return -1;
            Method getManager = targetCtx.getClass().getMethod("getManager");
            Object manager = getManager.invoke(targetCtx);
            if (manager == null) return -1;
            Method findSessions = manager.getClass().getMethod("findSessions");
            String[] ids = (String[]) findSessions.invoke(manager);
            if (ids == null) return 0;
            Method findSession = manager.getClass().getMethod("findSession", String.class);
            for (int i = 0; i < ids.length; i++) {
                try {
                    Object sess = findSession.invoke(manager, ids[i]);
                    if (sess != null) {
                        Method expire = sess.getClass().getMethod("expire");
                        expire.invoke(sess);
                        count++;
                    }
                } catch (Exception ignore) {}
            }
        } catch (Exception e) {
            return -1;
        }
        return count;
    }

    /** Expires all active sessions. Returns the count of expired sessions or -1 on error. */
    private int expireAllSessions(Object sc) {
        int count = 0;
        try {
            Object stdCtx = getStandardContext(sc);
            if (stdCtx == null) return -1;
            Method getManager = stdCtx.getClass().getMethod("getManager");
            Object manager = getManager.invoke(stdCtx);
            if (manager == null) return -1;
            Method findSessions = manager.getClass().getMethod("findSessions");
            String[] ids = (String[]) findSessions.invoke(manager);
            if (ids == null) return 0;
            Method findSession = manager.getClass().getMethod("findSession", String.class);
            for (int i = 0; i < ids.length; i++) {
                try {
                    Object sess = findSession.invoke(manager, ids[i]);
                    if (sess != null) {
                        Method expire = sess.getClass().getMethod("expire");
                        expire.invoke(sess);
                        count++;
                    }
                } catch (Exception ignore) {}
            }
        } catch (Exception e) {
            return -1;
        }
        return count;
    }

    /** Generates a full thread dump with deadlock detection. */
    private String getThreadDump() {
        StringBuilder sb = new StringBuilder();
        Map<Thread, StackTraceElement[]> allThreads = Thread.getAllStackTraces();
        List<Thread> threadList = new ArrayList<>(allThreads.keySet());
        Collections.sort(threadList, new Comparator<Thread>() {
            public int compare(Thread a, Thread b) {
                return a.getName().compareTo(b.getName());
            }
        });

        // Deadlock detection (Java 5+)
        java.util.Set<Long> deadlockedIds = new java.util.HashSet<>();
        try {
            long[] dlIds = java.lang.management.ManagementFactory.getThreadMXBean()
                               .findDeadlockedThreads();
            if (dlIds != null) {
                for (long id : dlIds) deadlockedIds.add(id);
            }
        } catch (Exception ignore) {}

        sb.append("=== Thread Dump — ").append(new Date()).append(" ===\n");
        sb.append("Active threads: ").append(threadList.size()).append("\n");
        if (!deadlockedIds.isEmpty()) {
            sb.append("*** DEADLOCK DETECTED — ").append(deadlockedIds.size())
              .append(" thread(s) blocked ***\n");
        }
        sb.append("\n");

        Iterator<Thread> it = threadList.iterator();
        while (it.hasNext()) {
            Thread t = it.next();
            StackTraceElement[] stack = allThreads.get(t);
            // Thread.getId() deprecated since Java 19 → threadId() via reflection, fallback to getId()
            long tid;
            try { tid = (Long) Thread.class.getMethod("threadId").invoke(t); }
            catch (Exception ex) { tid = t.getId(); }
            boolean isDeadlocked = deadlockedIds.contains(tid);
            if (isDeadlocked) sb.append("*** DEADLOCK *** "); // highlighted in the UI
            sb.append("\"").append(t.getName()).append("\"");
            sb.append(" id=").append(tid);
            sb.append(" [").append(t.getState()).append("]");
            if (t.isDaemon()) sb.append(" daemon");
            sb.append(" priority=").append(t.getPriority()).append("\n");
            if (stack != null) {
                for (int i = 0; i < stack.length; i++) {
                    sb.append("    at ").append(stack[i].toString()).append("\n");
                }
            }
            sb.append("\n");
        }
        return sb.toString();
    }

    private String fmtSize(long bytes) {
        if (bytes < 1024L)           return bytes + " B";
        if (bytes < 1024L * 1024)    return (bytes / 1024) + " KB";
        if (bytes < 1024L*1024*1024) return (bytes / (1024L*1024)) + " MB";
        return String.valueOf(bytes / (1024L*1024*1024)) + " GB";
    }

    private String fmtUptime(long ms) {
        long s = ms / 1000;
        long m = s / 60; s = s % 60;
        long h = m / 60; m = m % 60;
        long d = h / 24; h = h % 24;
        if (d > 0) return d + "d " + h + "h " + m + "m";
        if (h > 0) return h + "h " + m + "m " + s + "s";
        return m + "m " + s + "s";
    }

    /** Sums the size of all files (non-recursive) in a directory. */
    private long calcDirFilesSize(File dir) {
        if (dir == null || !dir.exists() || !dir.isDirectory()) return 0L;
        File[] files = dir.listFiles();
        if (files == null) return 0L;
        long size = 0L;
        for (int i = 0; i < files.length; i++) {
            if (files[i].isFile()) size += files[i].length();
        }
        return size;
    }

    /**
     * Deletes files (not subdirectories) in a directory.
     * @param exts  accepted lowercase extensions (e.g. ".pdf"), or null = all files
     * @return long[] {deleted count, bytes freed}
     */
    private long[] deleteFilesInDir(File dir, String[] exts) {
        long[] r = {0L, 0L};
        if (dir == null || !dir.exists() || !dir.isDirectory()) return r;
        File[] files = dir.listFiles();
        if (files == null) return r;
        for (int i = 0; i < files.length; i++) {
            if (!files[i].isFile()) continue;
            if (exts != null) {
                String name = files[i].getName().toLowerCase();
                boolean match = false;
                for (int j = 0; j < exts.length; j++) {
                    if (name.endsWith(exts[j])) { match = true; break; }
                }
                if (!match) continue;
            }
            long sz = files[i].length();
            if (files[i].delete()) { r[0]++; r[1] += sz; }
        }
        return r;
    }

    private long[] cleanTomcatTemp(String catBase) {
        long[] total = {0L, 0L};
        String[] dirs = {catBase + "/temp", catBase + "/tmp"};
        for (int i = 0; i < dirs.length; i++) {
            File d = new File(dirs[i]);
            if (!d.exists()) continue;
            long[] r = deleteFilesInDir(d, null);
            total[0] += r[0]; total[1] += r[1];
        }
        return total;
    }

    /** Recursively sums all file sizes in a directory. */
    private long calcDirSizeRecursive(File dir) {
        if (dir == null || !dir.exists() || !dir.isDirectory()) return 0L;
        File[] files = dir.listFiles();
        if (files == null) return 0L;
        long size = 0L;
        for (int i = 0; i < files.length; i++) {
            if (files[i].isFile()) size += files[i].length();
            else if (files[i].isDirectory()) size += calcDirSizeRecursive(files[i]);
        }
        return size;
    }

    /**
     * Recursively deletes all files while preserving directory structure.
     * @return long[] {deleted file count, bytes freed}
     */
    private long[] deleteFilesRecursive(File dir) {
        long[] r = {0L, 0L};
        if (dir == null || !dir.exists() || !dir.isDirectory()) return r;
        File[] files = dir.listFiles();
        if (files == null) return r;
        for (int i = 0; i < files.length; i++) {
            if (files[i].isFile()) {
                long sz = files[i].length();
                if (files[i].delete()) { r[0]++; r[1] += sz; }
            } else if (files[i].isDirectory()) {
                long[] sub = deleteFilesRecursive(files[i]);
                r[0] += sub[0]; r[1] += sub[1];
            }
        }
        return r;
    }

    /** Appends an entry to the in-memory audit log (max 50 entries, stored in ServletContext). */
    private void auditLog(Object ctx, String action, String ip) {
        try {
            javax.servlet.ServletContext sc = (javax.servlet.ServletContext) ctx;
            synchronized (sc) {
                @SuppressWarnings("unchecked")
                java.util.LinkedList<String> log =
                    (java.util.LinkedList<String>) sc.getAttribute("lv_audit");
                if (log == null) {
                    log = new java.util.LinkedList<>();
                    sc.setAttribute("lv_audit", log);
                }
                String ts = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss")
                                .format(new java.util.Date());
                log.addFirst(ts + " \u2014 " + action + " (" + ip + ")");
                if (log.size() > 50) log.removeLast();
            }
        } catch (Exception ignore) {}
    }
%>
<%
    // ============================================================
    // CONFIGURATION
    // ============================================================
    // Password resolution order (first non-empty value wins):
    //   1. JVM system property  : -Dtomcatvigil.password=…      (in CATALINA_OPTS / setenv.sh)
    //   2. Environment variable : TOMCATVIGIL_PASSWORD=…        (OS, Docker, systemd)
    //
    // If neither is set, the page returns HTTP 503 and refuses to serve.
    // !! No default password — must be configured before any deployment !!
    //
    // Optional properties:
    //   -Dtomcatvigil.requirehttps=true   Force HTTPS redirect (default: false)
    //   -Dtomcatvigil.trustedproxy=<IP>   Trusted reverse-proxy IP for X-Forwarded-For
    //                                      and X-Forwarded-Proto (default: disabled)
    String _pwd = System.getProperty("tomcatvigil.password");
    if (_pwd == null || _pwd.isEmpty()) _pwd = System.getenv("TOMCATVIGIL_PASSWORD");
    if (_pwd == null || _pwd.isEmpty()) {
        response.setStatus(503);
        %><!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Tomcat Vigil — Not Configured</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:Consolas,Monaco,monospace;background:#12121a;color:#ccc;display:flex;justify-content:center;align-items:center;height:100vh}
.box{background:#1e1e2a;padding:2.5em 3em;border-radius:8px;border:1px solid #6a2020;text-align:center;max-width:480px}
h2{color:#ff7070;margin-bottom:1em}p{color:#c08080;font-size:.9em;line-height:1.6}code{background:#12121a;padding:2px 6px;border-radius:3px;color:#ffaa44;font-size:.85em}</style></head>
<body><div class="box">
<h2>&#9888; Tomcat Vigil — Not Configured</h2>
<p>No password is set. Tomcat Vigil refuses to start without a password.<br><br>
Configure one of the following before deploying:<br><br>
<code>-Dtomcatvigil.password=yourpassword</code><br><br>or<br><br>
<code>TOMCATVIGIL_PASSWORD=yourpassword</code> (env var)</p>
</div></body></html><%
        return;
    }
    final String ACCESS_PASSWORD = _pwd;
    final int    MAX_SCAN_MB     = 20;
    final int    MAX_LINES       = 5000;

    // ============================================================
    // PROXY + HTTPS CONFIGURATION
    // ============================================================
    final String REQUIRE_HTTPS = System.getProperty("tomcatvigil.requirehttps", "");
    final String TRUSTED_PROXY = System.getProperty("tomcatvigil.trustedproxy", "").trim();

    // Pre-compute SHA-256 hash of ACCESS_PASSWORD for constant-time comparison.
    // Both hashes are always 32 bytes → no length-based timing oracle.
    // SHA-256 is guaranteed available in all JRE >= 1.4.
    byte[] _pwdHashBytes;
    try {
        _pwdHashBytes = java.security.MessageDigest.getInstance("SHA-256")
                            .digest(ACCESS_PASSWORD.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    } catch (java.security.NoSuchAlgorithmException _e) {
        _pwdHashBytes = new byte[0]; // unreachable: SHA-256 is mandatory per JCA spec
    }
    final byte[] ACCESS_PASSWORD_HASH = _pwdHashBytes;

    // ============================================================
    // HTTPS ENFORCEMENT (optional — requires tomcatvigil.requirehttps=true)
    // ============================================================
    if ("true".equalsIgnoreCase(REQUIRE_HTTPS)) {
        boolean _secure = request.isSecure();
        // Behind a trusted reverse proxy: honour X-Forwarded-Proto
        if (!_secure && !TRUSTED_PROXY.isEmpty()
                && TRUSTED_PROXY.equals(request.getRemoteAddr())) {
            _secure = "https".equalsIgnoreCase(request.getHeader("X-Forwarded-Proto"));
        }
        if (!_secure) {
            String _httpsUrl = "https://" + request.getServerName() + request.getRequestURI();
            String _qs = request.getQueryString();
            if (_qs != null) _httpsUrl += "?" + _qs;
            response.sendRedirect(_httpsUrl);
            return;
        }
    }

    // ============================================================
    // SECURITY HEADERS — applied to every response path
    // ============================================================
    response.setHeader("X-Frame-Options",        "DENY");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Referrer-Policy",        "no-referrer");
    {
        // HSTS: only when the connection is confirmed secure (direct TLS or via trusted proxy)
        boolean _isHttps = request.isSecure()
            || (!TRUSTED_PROXY.isEmpty()
                && TRUSTED_PROXY.equals(request.getRemoteAddr())
                && "https".equalsIgnoreCase(request.getHeader("X-Forwarded-Proto")));
        if (_isHttps) {
            response.setHeader("Strict-Transport-Security", "max-age=31536000");
        }
    }

    // ============================================================
    // AUTHENTICATION + RATE LIMITING (5 failures → 60s lockout per IP)
    // ============================================================
    if (!ACCESS_PASSWORD.isEmpty()) {
        // --- Rate limiting ---
        @SuppressWarnings("unchecked")
        java.util.Map<String, long[]> loginAttempts =
            (java.util.Map<String, long[]>) application.getAttribute("lv_attempts");
        if (loginAttempts == null) {
            synchronized (application) {
                loginAttempts = (java.util.Map<String, long[]>) application.getAttribute("lv_attempts");
                if (loginAttempts == null) {
                    loginAttempts = new java.util.HashMap<>();
                    application.setAttribute("lv_attempts", loginAttempts);
                }
            }
        }
        // Resolve real client IP (handles trusted reverse proxy via X-Forwarded-For)
        String clientIp = request.getRemoteAddr();
        if (!TRUSTED_PROXY.isEmpty() && TRUSTED_PROXY.equals(clientIp)) {
            String _xff = request.getHeader("X-Forwarded-For");
            if (_xff != null && !_xff.isEmpty()) {
                int _comma = _xff.indexOf(',');
                clientIp = (_comma > 0 ? _xff.substring(0, _comma) : _xff).trim();
            }
        }
        long nowMs = System.currentTimeMillis();
        long[] attemptData;
        synchronized (loginAttempts) {
            // Passive cleanup: remove entries expired for more than 5 min
            java.util.Iterator<java.util.Map.Entry<String, long[]>> it = loginAttempts.entrySet().iterator();
            while (it.hasNext()) {
                long[] v = it.next().getValue();
                if (nowMs - v[1] > 300_000L) it.remove();
            }
            attemptData = loginAttempts.getOrDefault(clientIp, new long[]{0L, 0L});
        }
        boolean rateLimited = nowMs < attemptData[1]; // lockUntil is in the future
        long remainSec = rateLimited ? (attemptData[1] - nowMs) / 1000L + 1 : 0L;

        // --- Password check ---
        String submittedPwd = request.getParameter("pwd");
        boolean authenticated = Boolean.TRUE.equals(session.getAttribute("lv_auth"));
        // Compare SHA-256 hashes (always 32 bytes) — eliminates timing oracle on password length.
        if (!rateLimited && submittedPwd != null && java.security.MessageDigest.isEqual(
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(submittedPwd.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                ACCESS_PASSWORD_HASH)) {
            session.setAttribute("lv_auth", Boolean.TRUE);
            auditLog(application, "login", clientIp);
            // Success: reset attempt counter
            synchronized (loginAttempts) { loginAttempts.remove(clientIp); }
            // PRG: redirect to GET to prevent the login POST
            // from triggering the CSRF check in the actions section
            response.sendRedirect(request.getRequestURI());
            return;
        } else if (!authenticated && submittedPwd != null && !rateLimited) {
            // Failure: increment attempt counter
            synchronized (loginAttempts) {
                long failCount = attemptData[0] + 1;
                long lockUntil = (failCount >= 5) ? nowMs + 60_000L : 0L;
                loginAttempts.put(clientIp, new long[]{failCount, lockUntil});
                attemptData = loginAttempts.get(clientIp);
                rateLimited = lockUntil > 0;
                remainSec   = rateLimited ? 60L : 0L;
            }
        }
        if (!authenticated) {
%><!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Tomcat Vigil</title>
<style>*{box-sizing:border-box;margin:0;padding:0}body{font-family:Consolas,Monaco,monospace;background:#12121a;color:#ccc;display:flex;justify-content:center;align-items:center;height:100vh}
.box{background:#1e1e2a;padding:2.5em 3em;border-radius:8px;border:1px solid #3a3a5a;text-align:center;width:320px}
h2{color:#8a8aee;margin-bottom:1.5em}input[type=password]{width:100%;background:#12121a;border:1px solid #3a3a5a;color:#e0e0e0;padding:.6em;border-radius:4px;font-family:inherit;font-size:1em;margin-bottom:.8em}
button{width:100%;background:#4a4aaa;border:none;color:#fff;padding:.65em;border-radius:4px;cursor:pointer;font-size:1em}
.err{color:#ff7070;margin-top:.8em;font-size:.85em}
.warn{color:#ffaa44;margin-top:.8em;font-size:.85em}</style></head>
<body><div class="box"><h2>&#128274; Tomcat Vigil</h2>
<% if (rateLimited) { %>
<p class="warn">&#128683; Too many attempts. Try again in <%= remainSec %>&nbsp;s.</p>
<% } else { %>
<form method="post"><input type="password" name="pwd" placeholder="Password" autofocus/>
<button type="submit">Sign in</button>
<% if (submittedPwd != null) { %><p class="err">Wrong password</p><% } %>
</form>
<% } %>
</div></body></html><%
            return;
        }
    }

    // ============================================================
    // CSRF TOKEN — generated after auth, stored in session
    // ============================================================
    String csrfToken = (String) session.getAttribute("lv_csrf");
    if (csrfToken == null) {
        csrfToken = java.util.UUID.randomUUID().toString();
        session.setAttribute("lv_csrf", csrfToken);
    }

    // ============================================================
    // PING endpoint (post-reload polling from JavaScript)
    // ============================================================
    if ("1".equals(request.getParameter("_ping"))) {
        response.setStatus(200);
        response.getWriter().write("ok");
        return;
    }

    // ============================================================
    // ACTION HANDLING (POST → PRG redirect)
    // ============================================================
    String selfUrl = request.getRequestURI();

    if ("POST".equals(request.getMethod())) {
        // CSRF validation — all POST actions must carry a valid token
        String submittedCsrf = request.getParameter("_csrf");
        if (!csrfToken.equals(submittedCsrf)) {
            response.sendError(403, "CSRF token invalide");
            return;
        }

        String action = request.getParameter("action");
        String redirectTab = request.getParameter("currentTab");
        if (redirectTab == null) redirectTab = "server";
        if (!"logs".equals(redirectTab) && !"server".equals(redirectTab)) redirectTab = "server";

        // Resolve real client IP for audit log (same proxy logic as login)
        String clientIpAction = request.getRemoteAddr();
        if (!TRUSTED_PROXY.isEmpty() && TRUSTED_PROXY.equals(clientIpAction)) {
            String _xffA = request.getHeader("X-Forwarded-For");
            if (_xffA != null && !_xffA.isEmpty()) {
                int _commaA = _xffA.indexOf(',');
                clientIpAction = (_commaA > 0 ? _xffA.substring(0, _commaA) : _xffA).trim();
            }
        }

        if ("logout".equals(action)) {
            auditLog(application, "logout", clientIpAction);
            session.invalidate();
            response.sendRedirect(selfUrl);
            return;

        } else if ("reload".equals(action)) {
            String reloadTarget = request.getParameter("reloadTarget");
            if (reloadTarget == null || reloadTarget.trim().isEmpty()) {
                reloadTarget = request.getContextPath();
                if (reloadTarget.isEmpty()) reloadTarget = "/";
            }
            auditLog(application, "reload:" + reloadTarget, clientIpAction);
            String result = triggerReloadByPath(application, reloadTarget);
            // Flash stored in session — not in URL — to prevent forged flash messages
            session.setAttribute("lv_flash", result.equals("OK") ? "reload_pending" : result);
            response.sendRedirect(selfUrl + "?tab=" + redirectTab);
            return;

        } else if ("expireSessions".equals(action)) {
            String expireTarget = request.getParameter("expireTarget");
            int expired;
            if (expireTarget != null && !expireTarget.trim().isEmpty()) {
                expired = expireSessionsByPath(application, expireTarget);
                auditLog(application, "expireSessions:" + expireTarget + " (" + expired + ")", clientIpAction);
            } else {
                expired = expireAllSessions(application);
                auditLog(application, "expireSessions (" + expired + ")", clientIpAction);
            }
            session.setAttribute("lv_flash", expired >= 0 ? "expire_ok:" + expired : "expire_err");
            response.sendRedirect(selfUrl + "?tab=" + redirectTab);
            return;

        } else if ("threadDump".equals(action)) {
            auditLog(application, "threadDump", clientIpAction);
            // Thread dump inline (no redirect, direct text response)
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write(getThreadDump());
            return;

        } else if ("cleanTomcatTemp".equals(action)) {
            String cb = System.getProperty("catalina.base");
            if (cb == null) cb = System.getProperty("catalina.home");
            if (cb == null) cb = ".";
            long[] r = cleanTomcatTemp(cb);
            auditLog(application, "cleanTomcatTemp (" + r[0] + " fichiers, " + r[1] + " octets)", clientIpAction);
            session.setAttribute("lv_flash", "cleanTomcat:" + r[0] + ":" + r[1]);
            response.sendRedirect(selfUrl + "?tab=" + redirectTab);
            return;

        } else if ("cleanWebappTemp".equals(action)) {
            Object tmpA = application.getAttribute("javax.servlet.context.tempdir");
            if (tmpA == null) tmpA = application.getAttribute("jakarta.servlet.context.tempdir");
            long[] r = (tmpA instanceof File) ? deleteFilesRecursive((File) tmpA) : new long[]{0L, 0L};
            auditLog(application, "cleanWebappTemp (" + r[0] + " fichiers, " + r[1] + " octets)", clientIpAction);
            session.setAttribute("lv_flash", "cleanWebappTemp:" + r[0] + ":" + r[1]);
            response.sendRedirect(selfUrl + "?tab=" + redirectTab);
            return;
        }
    }

    // ============================================================
    // COMMON PARAMETERS
    // ============================================================
    String activeTab = request.getParameter("tab");
    if (activeTab == null || (!activeTab.equals("logs") && !activeTab.equals("server"))) {
        activeTab = "logs";
    }

    // Flash messages are stored in session (not URL) to prevent forged flash injection.
    // Exception: reload_ok is set by client-side JS polling and kept as URL param (benign, validated).
    String flash = (String) session.getAttribute("lv_flash");
    session.removeAttribute("lv_flash");
    if (flash == null) {
        // Accept reload_ok from URL only (client-side JS, authenticated context, validated elapsed)
        String _urlFlash = request.getParameter("flash");
        if ("reload_ok".equals(_urlFlash)) flash = "reload_ok";
    }
    if (flash == null) flash = "";

    // ============================================================
    // LOGS TAB — parameters and file reading
    // ============================================================
    String catalinaBase = System.getProperty("catalina.base");
    if (catalinaBase == null) catalinaBase = System.getProperty("catalina.home");
    if (catalinaBase == null) catalinaBase = ".";
    String defaultLogPath = catalinaBase + "/logs/catalina.out";

    List<File> availableFiles = new ArrayList<>();
    File logsDirFile = new File(catalinaBase + "/logs");
    if (logsDirFile.exists() && logsDirFile.isDirectory()) {
        File[] files = logsDirFile.listFiles(new FilenameFilter() {
            public boolean accept(File dir, String name) {
                String n = name.toLowerCase();
                return n.endsWith(".log") || n.endsWith(".out") || n.endsWith(".txt");
            }
        });
        if (files != null) {
            Arrays.sort(files, new Comparator<File>() {
                public int compare(File a, File b) {
                    long ta = a.lastModified(), tb = b.lastModified();
                    return tb > ta ? 1 : (tb < ta ? -1 : 0);
                }
            });
            for (int i = 0; i < files.length; i++) availableFiles.add(files[i]);
        }
    }

    String logPath = request.getParameter("logPath");
    if (logPath == null || logPath.trim().isEmpty()) logPath = defaultLogPath;

    // Path traversal protection: restrict log reading to $CATALINA_BASE/logs only.
    try {
        String canonicalRequested = new File(logPath).getCanonicalPath();
        String canonicalLogsDir   = logsDirFile.getCanonicalPath();
        boolean isInLogsDir = canonicalRequested.startsWith(canonicalLogsDir + File.separator)
                           || canonicalRequested.equals(canonicalLogsDir);
        if (!isInLogsDir) {
            logPath = defaultLogPath; // silent reset — error will surface if the file does not exist
        }
    } catch (IOException e) {
        logPath = defaultLogPath;
    }

    // ============================================================
    // FULL LOG FILE DOWNLOAD
    // ============================================================
    if ("1".equals(request.getParameter("download"))) {
        File dlFile = new File(logPath);
        if (dlFile.exists() && dlFile.isFile()) {
            String dlName = dlFile.getName();
            response.setContentType("application/octet-stream");
            response.setHeader("Content-Disposition", "attachment; filename=\"" + dlName.replace("\"", "") + "\"");
            response.setContentLengthLong(dlFile.length());
            javax.servlet.ServletOutputStream sos = response.getOutputStream();
            java.io.FileInputStream fis = new java.io.FileInputStream(dlFile);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = fis.read(buf)) != -1) sos.write(buf, 0, n);
            } finally {
                fis.close();
            }
        } else {
            response.sendError(404, "Fichier introuvable : " + escapeHtml(logPath));
        }
        return;
    }

    int numLines = 200;
    try { numLines = Integer.parseInt(request.getParameter("lines")); } catch (Exception e) {}
    numLines = Math.max(10, Math.min(numLines, MAX_LINES));

    String filter = request.getParameter("filter");
    if (filter == null) filter = "";
    filter = filter.trim();

    boolean useRegex      = "1".equals(request.getParameter("filterRegex"));
    boolean caseSensitive = "1".equals(request.getParameter("filterCase"));

    int refreshSec = 0;
    try { refreshSec = Integer.parseInt(request.getParameter("refresh")); } catch (Exception e) {}
    if (refreshSec < 0) refreshSec = 0;

    File          logFile    = new File(logPath);
    List<String>  logLines   = new ArrayList<>();
    String logErrorMsg = null;
    java.util.regex.Pattern filterPat = null;
    if (!filter.isEmpty() && useRegex) {
        // Guard 1: reject overly long patterns before compilation
        if (filter.length() > 500) {
            logErrorMsg = "Regex too long (max 500 chars).";
            useRegex = false;
        } else {
            try {
                int flags = caseSensitive ? 0 : java.util.regex.Pattern.CASE_INSENSITIVE;
                filterPat = java.util.regex.Pattern.compile(filter, flags);
            } catch (java.util.regex.PatternSyntaxException ex) {
                logErrorMsg = "Regex invalide : " + ex.getMessage();
            }
        }
    }
    long   fileSize   = 0;
    String lastModStr = "-";
    SimpleDateFormat sdf = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss");
    String nowStr = sdf.format(new Date());

    if (!logFile.exists()) {
        logErrorMsg = "File not found: " + logPath;
    } else if (!logFile.canRead()) {
        logErrorMsg = "Access denied: " + logPath;
    } else {
        fileSize   = logFile.length();
        lastModStr = sdf.format(new Date(logFile.lastModified()));
        if (logErrorMsg == null) {
            if (filterPat != null) {
                // Guard 2: run regex matching in a daemon thread with a hard timeout.
                // Java's regex engine cannot be interrupted mid-match, but we can
                // refuse to wait beyond the timeout and return an error to the user.
                // The daemon thread will complete (or be killed on JVM shutdown).
                final int  _REGEX_TIMEOUT_MS = 10000; // 10 seconds
                final File _lf  = logFile;
                final int  _nl  = numLines;
                final String _fi = filter;
                final java.util.regex.Pattern _fp = filterPat;
                final boolean _cs = caseSensitive;
                @SuppressWarnings("unchecked")
                final java.util.List<String>[] _res = new java.util.List[1];
                final String[] _err = { null };
                Thread _reader = new Thread(new Runnable() {
                    public void run() {
                        try {
                            _res[0] = readLog(_lf, _nl, _fi, _fp, _cs, MAX_SCAN_MB);
                        } catch (Exception ex) {
                            _err[0] = "Error: " + ex.getMessage();
                        }
                    }
                });
                _reader.setDaemon(true);
                _reader.start();
                try { _reader.join(_REGEX_TIMEOUT_MS); } catch (InterruptedException _ie) {
                    Thread.currentThread().interrupt();
                }
                if (_reader.isAlive()) {
                    logErrorMsg = "Regex timeout (" + (_REGEX_TIMEOUT_MS / 1000)
                                + "s): pattern too complex, please simplify.";
                } else {
                    if (_res[0] != null) logLines = _res[0];
                    if (logErrorMsg == null && _err[0] != null) logErrorMsg = _err[0];
                }
            } else {
                // Non-regex path: direct call, no timeout overhead
                try { logLines = readLog(logFile, numLines, filter, null, caseSensitive, MAX_SCAN_MB); }
                catch (Exception ex) { logErrorMsg = "Error: " + ex.getMessage(); }
            }
        }
    }

    boolean logInList = false;
    for (int i = 0; i < availableFiles.size(); i++) {
        if (availableFiles.get(i).getAbsolutePath().equals(logFile.getAbsolutePath())) {
            logInList = true; break;
        }
    }

    // ============================================================
    // SERVER TAB — data collection
    // ============================================================
    Runtime rt = Runtime.getRuntime();
    long memTotal = rt.totalMemory();
    long memFree  = rt.freeMemory();
    long memUsed  = memTotal - memFree;
    long memMax   = rt.maxMemory();
    int memPct    = (int) (memUsed * 100L / memMax);

    // GC stats (Java 5+)
    java.util.List<java.lang.management.GarbageCollectorMXBean> gcBeans =
        java.lang.management.ManagementFactory.getGarbageCollectorMXBeans();

    // Metaspace / Non-heap (Java 5+, pool Metaspace Java 8+)
    long metaUsed = -1L, metaMax = -1L;
    try {
        java.lang.management.MemoryUsage nonHeap =
            java.lang.management.ManagementFactory.getMemoryMXBean().getNonHeapMemoryUsage();
        metaUsed = nonHeap.getUsed();
        metaMax  = nonHeap.getMax(); // -1 if unlimited
        for (java.lang.management.MemoryPoolMXBean pool :
                java.lang.management.ManagementFactory.getMemoryPoolMXBeans()) {
            if (pool.getName().contains("Metaspace")) {
                metaUsed = pool.getUsage().getUsed();
                metaMax  = pool.getUsage().getMax();
                break;
            }
        }
    } catch (Exception ignore) {}

    String jvmVersion    = System.getProperty("java.version", "?");
    String jvmVendor     = System.getProperty("java.vendor", "?");
    String osName        = System.getProperty("os.name", "?");
    String osVersion     = System.getProperty("os.version", "?");
    String osArch        = System.getProperty("os.arch", "?");
    String catalinaHome  = System.getProperty("catalina.home", "?");
    String tomcatVersion = application.getServerInfo();
    String contextPath   = request.getContextPath();
    String docRoot       = application.getRealPath("/");

    String jvmUptime = "?";
    try {
        long uptimeMs = ManagementFactory.getRuntimeMXBean().getUptime();
        jvmUptime = fmtUptime(uptimeMs);
    } catch (Exception e) {}

    int sessionCount = getSessionCount(application);
    java.util.List<String[]> deployedWebapps = getDeployedWebapps(application);

    // ============================================================
    // CPU & PHYSICAL RAM via OperatingSystemMXBean
    // ============================================================
    java.lang.management.OperatingSystemMXBean osMxBean =
        ManagementFactory.getOperatingSystemMXBean();

    int    cpuCores   = osMxBean.getAvailableProcessors();
    double sysLoadAvg = osMxBean.getSystemLoadAverage(); // -1 on Windows
    // Load %: load average / core count. One core at 100% = load of 1.0
    int    loadPct    = (sysLoadAvg >= 0)
                      ? (int) Math.min(100, Math.round(sysLoadAvg / cpuCores * 100.0))
                      : -1;

    // Extended metrics (com.sun.management.OperatingSystemMXBean — Oracle/Sun JVM only)
    // Accessed via reflection to avoid a compile-time dependency.
    long processCpuTimeNs = -1;
    long physMemTotal     = -1;
    long physMemFree      = -1;
    long swapTotal        = -1;
    long swapFree         = -1;
    try { Object v = osMxBean.getClass().getMethod("getProcessCpuTime").invoke(osMxBean);
          if (v instanceof Long) processCpuTimeNs = (Long) v; } catch (Exception ignore) {}
    try { Object v = osMxBean.getClass().getMethod("getTotalPhysicalMemorySize").invoke(osMxBean);
          if (v instanceof Long) physMemTotal = (Long) v; } catch (Exception ignore) {}
    try { Object v = osMxBean.getClass().getMethod("getFreePhysicalMemorySize").invoke(osMxBean);
          if (v instanceof Long) physMemFree = (Long) v; } catch (Exception ignore) {}
    try { Object v = osMxBean.getClass().getMethod("getTotalSwapSpaceSize").invoke(osMxBean);
          if (v instanceof Long) swapTotal = (Long) v; } catch (Exception ignore) {}
    try { Object v = osMxBean.getClass().getMethod("getFreeSwapSpaceSize").invoke(osMxBean);
          if (v instanceof Long) swapFree = (Long) v; } catch (Exception ignore) {}

    long physMemUsed  = (physMemTotal >= 0 && physMemFree >= 0) ? physMemTotal - physMemFree : -1;
    int  physMemPct   = (physMemTotal > 0 && physMemUsed >= 0)
                      ? (int)(physMemUsed * 100L / physMemTotal) : -1;
    long swapUsed     = (swapTotal >= 0 && swapFree >= 0) ? swapTotal - swapFree : -1;
    int  swapPct      = (swapTotal > 0 && swapUsed >= 0)
                      ? (int)(swapUsed * 100L / swapTotal) : -1;
    // Total JVM process CPU time: ns → ms for fmtUptime
    String processCpuTimeStr = processCpuTimeNs >= 0
                             ? fmtUptime(processCpuTimeNs / 1000000L) : "?";

    // ============================================================
    // HTTP CONNECTOR STATS — via JMX GlobalRequestProcessor (Java 5+, Tomcat 6+)
    // Object[] per connector: {name, requestCount, errorCount, bytesReceived, bytesSent, processingTime}
    // ============================================================
    java.util.List<Object[]> httpConnectors = new java.util.ArrayList<>();
    try {
        javax.management.MBeanServer mbs = java.lang.management.ManagementFactory.getPlatformMBeanServer();
        // Tomcat 7-10: "Catalina" domain (Tomcat 10 may use "Tomcat" depending on config)
        for (String domain : new String[]{"Catalina", "Tomcat"}) {
            java.util.Set<javax.management.ObjectName> names = mbs.queryNames(
                new javax.management.ObjectName(domain + ":type=GlobalRequestProcessor,name=*"), null);
            for (javax.management.ObjectName on : names) {
                try {
                    long reqCount  = ((Number) mbs.getAttribute(on, "requestCount")).longValue();
                    long errCount  = ((Number) mbs.getAttribute(on, "errorCount")).longValue();
                    long bytesRcv  = ((Number) mbs.getAttribute(on, "bytesReceived")).longValue();
                    long bytesSent = ((Number) mbs.getAttribute(on, "bytesSent")).longValue();
                    long procTime  = ((Number) mbs.getAttribute(on, "processingTime")).longValue(); // ms
                    String cname   = on.getKeyProperty("name");
                    httpConnectors.add(new Object[]{cname, reqCount, errCount, bytesRcv, bytesSent, procTime});
                } catch (Exception ignore) {}
            }
            if (!names.isEmpty()) break; // domain found, no need to try the other
        }
    } catch (Exception ignore) {}

    // ============================================================
    // DISK STORAGE — per partition (deduplicated by totalSpace)
    // ============================================================
    List<Object[]> diskEntries = new ArrayList<>(); // Object[] {label, path, total, usable, used, pct}
    {
        String[][] checkPaths = {
            {"Webapp",  docRoot != null ? docRoot : catalinaBase},
            {"Logs",    catalinaBase + "/logs"},
            {"Tomcat",  catalinaBase},
        };
        Set<Long> seenTotals = new HashSet<>();
        for (int i = 0; i < checkPaths.length; i++) {
            String dlabel = checkPaths[i][0];
            String dpath  = checkPaths[i][1];
            if (dpath == null) continue;
            File df = new File(dpath);
            if (!df.exists()) continue;
            long dtotal  = df.getTotalSpace();
            long dusable = df.getUsableSpace();
            if (dtotal == 0) continue;
            if (!seenTotals.add(dtotal)) continue; // same partition already counted
            long dused = dtotal - dusable;
            int  dpct  = (int)(dused * 100L / dtotal);
            diskEntries.add(new Object[]{dlabel, dpath, dtotal, dusable, dused, dpct});
        }
    }

    // ============================================================
    // CLEANUP SIZES — Tomcat temp directories
    // ============================================================
    final String[] TOMCAT_TEMP_DIRS = {catalinaBase + "/temp", catalinaBase + "/tmp"};
    long[] tomcatDirSizes = new long[TOMCAT_TEMP_DIRS.length];
    long   tomcatTempSz   = 0L;
    for (int i = 0; i < TOMCAT_TEMP_DIRS.length; i++) {
        File d = new File(TOMCAT_TEMP_DIRS[i]);
        if (d.exists()) { tomcatDirSizes[i] = calcDirFilesSize(d); tomcatTempSz += tomcatDirSizes[i]; }
    }

    // ============================================================
    // CLEANUP SIZES — Webapp work dir (compiled JSP classes)
    // javax.servlet.context.tempdir (Tomcat 9) or jakarta.servlet.context.tempdir (Tomcat 10)
    // ============================================================
    File    webappTempDir        = null;
    long    webappTempSz         = 0L;
    boolean webappTempIsDefault  = false;
    {
        Object tmpAttr = application.getAttribute("javax.servlet.context.tempdir");
        if (tmpAttr == null) tmpAttr = application.getAttribute("jakarta.servlet.context.tempdir");
        if (tmpAttr instanceof File) {
            webappTempDir = (File) tmpAttr;
            webappTempSz  = calcDirSizeRecursive(webappTempDir);
            // Detect default work dir: canonical path starts with $CATALINA_BASE/work/
            try {
                String canonWork   = new File(catalinaBase, "work").getCanonicalPath();
                String canonTmpDir = webappTempDir.getCanonicalPath();
                webappTempIsDefault = canonTmpDir.startsWith(canonWork);
            } catch (java.io.IOException ignore) {}
        }
    }

    // ============================================================
    // AUDIT LOG — read from ServletContext
    // ============================================================
    @SuppressWarnings("unchecked")
    java.util.LinkedList<String> auditEntries =
        (java.util.LinkedList<String>) application.getAttribute("lv_audit");
    if (auditEntries == null) auditEntries = new java.util.LinkedList<>();
%>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tomcat Vigil — <%= activeTab.equals("server") ? "Server" : "Logs — " + escapeHtml(logFile.getName()) %></title>
<style>
/* ---- Reset ---- */
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;overflow:hidden}
body{font-family:Consolas,Monaco,'Courier New',monospace;font-size:13px;background:#12121a;color:#c8c8d4;display:flex;flex-direction:column}

/* ---- Tabs ---- */
#tabbar{background:#16162a;border-bottom:2px solid #252540;display:flex;align-items:flex-end;padding:0 8px;flex-shrink:0;gap:2px}
.tab{padding:7px 16px;cursor:pointer;border-radius:4px 4px 0 0;font-size:.85em;color:#7070a0;background:transparent;border:none;font-family:inherit;transition:all .15s;user-select:none}
.tab:hover{color:#c0c0e0;background:#1e1e38}
.tab.active{color:#e0e0ff;background:#1e1e2c;border-bottom:2px solid #1e1e2c;margin-bottom:-2px;font-weight:bold}

/* ---- Toolbar ---- */
#toolbar{background:#1e1e2c;border-bottom:1px solid #2e2e42;padding:5px 8px;flex-shrink:0;display:flex;flex-wrap:wrap;gap:4px;align-items:center}
label{font-size:.78em;color:#7878a0;white-space:nowrap}
select,input[type=text],input[type=number]{background:#12121a;border:1px solid #2e2e42;color:#d0d0e8;padding:3px 7px;border-radius:4px;font-family:inherit;font-size:.83em}
select:focus,input:focus{outline:none;border-color:#5555aa}
.btn{padding:3px 10px;border-radius:4px;border:none;cursor:pointer;font-size:.82em;font-family:inherit;white-space:nowrap}
.btn:hover{filter:brightness(1.15)}
.btn-apply {background:#3a3a88;color:#e0e0ff}
.btn-reload{background:#2a6e42;color:#c0f0d0}
.btn-bottom{background:#2a4a6e;color:#c0d8f0}
.sep{width:1px;background:#2e2e42;height:20px;flex-shrink:0;margin:0 2px}

/* ---- Log area ---- */
#log-wrap{flex:1;overflow:hidden;display:flex;flex-direction:column}
#log-scroll{flex:1;overflow:auto;padding:4px 6px}
#log-content{white-space:pre-wrap;word-break:break-all;line-height:1}
.ll{display:block;padding:0 3px}
.ll:hover{background:rgba(255,255,255,.04)}
.ll:nth-child(even){background:rgba(255,255,255,.018)}
.ll:nth-child(even):hover{background:rgba(255,255,255,.04)}
.l-fatal{color:#ff5080;font-weight:bold}
.l-error{color:#ff7070}
.l-warn {color:#ffaa44}
.l-info {color:#c8c8d4}
.l-debug{color:#7878a0}
.l-trace{color:#505070;padding-left:1.2em;opacity:.7}
mark{background:#e6c000;color:#000;border-radius:2px;padding:0 1px}
.msg-error{color:#ff7070;padding:16px}
.msg-empty{color:#505070;padding:32px;text-align:center}

/* ---- Server tab ---- */
#server-wrap{flex:1;overflow-y:auto;padding:12px;display:none;gap:12px;flex-wrap:wrap;align-content:flex-start}
.card{background:#1e1e2c;border:1px solid #2e2e42;border-radius:6px;padding:14px 16px;flex:1 1 360px;min-width:300px;max-width:calc(25% - 9px)}
.card h3{color:#8080cc;font-size:.85em;text-transform:uppercase;letter-spacing:.08em;margin-bottom:10px;border-bottom:1px solid #2e2e42;padding-bottom:6px}
.info-row{display:flex;justify-content:space-between;padding:3px 0;font-size:.82em;border-bottom:1px solid #1a1a2a}
.info-row:last-child{border-bottom:none}
.info-label{color:#7878a0}
.info-val{color:#c8c8d4;text-align:right;max-width:65%;word-break:break-all}
/* Memory bar */
.mem-bar{height:8px;background:#2a2a3a;border-radius:4px;margin:8px 0 4px;overflow:hidden}
.mem-fill{height:100%;border-radius:4px;transition:width .3s}
.mem-ok  {background:linear-gradient(90deg,#2a7a2a,#4aaa4a)}
.mem-warn{background:linear-gradient(90deg,#8a6a00,#ccaa00)}
.mem-crit{background:linear-gradient(90deg,#8a2a00,#cc5500)}
.mem-label{font-size:.75em;color:#7878a0;display:flex;justify-content:space-between}
/* Flash messages */
.flash{padding:8px 12px;border-radius:4px;margin-bottom:10px;font-size:.85em;flex:1 1 100%;max-width:100%}
.flash-ok  {background:#1a3a2a;border:1px solid #2a6a4a;color:#80f0a0}
.flash-err {background:#3a1a1a;border:1px solid #6a2a2a;color:#f08080}
.flash-info{background:#1a1a3a;border:1px solid #3a3a8a;color:#8080f0}
/* Reload section */
.danger-box{background:#2a1010;border:1px solid #6a2020;border-radius:4px;padding:10px;margin:10px 0;font-size:.82em;color:#f0a0a0}
.danger-box strong{color:#ff6060}
.btn-danger{background:#7a1a1a;color:#ffcccc;padding:6px 16px;border-radius:4px;border:none;cursor:pointer;font-family:inherit;font-size:.9em}
.btn-danger:hover{background:#a02020}
.btn-warn-action{background:#5a3a00;color:#ffcc80;padding:6px 16px;border-radius:4px;border:none;cursor:pointer;font-family:inherit;font-size:.9em}
.btn-warn-action:hover{background:#7a5200}
/* Thread dump */
#thread-dump-out{display:none;margin-top:10px;background:#12121a;border:1px solid #2e2e42;border-radius:4px;padding:8px;font-size:.78em;color:#9090aa;max-height:400px;overflow-y:auto;white-space:pre-wrap;word-break:break-all}
/* Thread dump modal */
#td-modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.87);z-index:200;overflow:auto;padding:24px 16px}
#td-modal-inner{max-width:960px;margin:0 auto;background:#1a1a2c;border:1px solid #3a3a5a;border-radius:8px;padding:16px}
#td-modal pre{white-space:pre-wrap;font-size:.78em;color:#9090aa;margin-top:10px;max-height:calc(100vh - 160px);overflow-y:auto;word-break:break-all}
#td-modal pre .dl{color:#ff7070;font-weight:bold}
/* Reload polling overlay */
#reload-overlay{display:none;position:fixed;inset:0;background:rgba(10,10,20,.92);z-index:100;flex-direction:column;align-items:center;justify-content:center;gap:16px}
#reload-overlay.active{display:flex}
.spinner{width:40px;height:40px;border:4px solid #3a3a5a;border-top-color:#6a6aee;border-radius:50%;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
#reload-msg{color:#c0c0e0;font-size:1em}
#reload-elapsed{color:#7070a0;font-size:.85em}

/* ---- Status bar ---- */
#statusbar{background:#1a1a28;border-top:1px solid #2e2e42;padding:3px 10px;display:flex;justify-content:space-between;align-items:center;flex-shrink:0;font-size:.75em;color:#606080}
#statusbar .st-left>span{margin-right:12px}

/* ---- Scrollbar ---- */
::-webkit-scrollbar{width:7px;height:7px}
::-webkit-scrollbar-track{background:#12121a}
::-webkit-scrollbar-thumb{background:#2e2e4a;border-radius:4px}
::-webkit-scrollbar-thumb:hover{background:#40406a}
</style>
</head>
<body>

<!-- ================================================================ -->
<!-- SECURITY WARNING (displayed when no password is set)             -->
<!-- ================================================================ -->
<% if (ACCESS_PASSWORD.isEmpty()) { %>
<div style="background:#3a1a00;border-bottom:2px solid #cc6600;padding:5px 12px;font-size:.8em;color:#ffcc80;display:flex;align-items:center;gap:8px;flex-shrink:0">
    <strong style="color:#ff9900">&#9888; WARNING</strong>
    This page is accessible without a password. Set <code>ACCESS_PASSWORD</code> before any production deployment.
</div>
<% } %>

<!-- ================================================================ -->
<!-- TABS                                                              -->
<!-- ================================================================ -->
<div id="tabbar">
    <button class="tab <%= activeTab.equals("logs")   ? "active" : "" %>" onclick="switchTab('logs')">&#128196; Logs</button>
    <button class="tab <%= activeTab.equals("server") ? "active" : "" %>" onclick="switchTab('server')">&#128187; Server</button>
    <button type="button" class="btn btn-reload" style="margin-left:auto;align-self:center;margin-right:4px"
            onclick="<%= activeTab.equals("logs") ? "reloadLogs()" : "location.reload()" %>">&#8635; Refresh</button>
    <% if (!ACCESS_PASSWORD.isEmpty()) { %>
    <div class="sep" style="margin:0 6px"></div>
    <button type="button" class="btn" style="align-self:center;margin-right:4px;background:#3a1a1a;color:#f0c0c0" onclick="logout()">Logout</button>
    <% } %>
</div>

<!-- ================================================================ -->
<!-- TOOLBAR (logs seulement)                                          -->
<!-- ================================================================ -->
<div id="toolbar" style="<%= activeTab.equals("server") ? "display:none" : "" %>">
<form id="logForm" method="get" action="<%= escapeHtml(selfUrl) %>">
<input type="hidden" name="tab" value="logs"/>

    <label>File&nbsp;:</label>
    <select name="logPath" style="max-width:240px" onchange="document.getElementById('logForm').submit()">
        <%
        for (int i = 0; i < availableFiles.size(); i++) {
            File f = (File) availableFiles.get(i);
            String sel = f.getAbsolutePath().equals(logFile.getAbsolutePath()) ? " selected" : "";
            out.print("<option value=\"" + escapeHtml(f.getAbsolutePath()) + "\"" + sel + ">"
                    + escapeHtml(f.getName()) + "</option>\n");
        }
        if (!logInList) {
            out.print("<option value=\"" + escapeHtml(logFile.getAbsolutePath()) + "\" selected>"
                    + escapeHtml(logFile.getName()) + " (custom)</option>\n");
        }
        %>
        <option value="">-- custom path --</option>
    </select>

    <div class="sep"></div>
    <label>Lines&nbsp;:</label>
    <input type="number" name="lines" id="linesInput" value="<%= numLines %>" min="10" max="<%= MAX_LINES %>" style="width:60px" oninput="updateLinesWarn(this.value)"/>
    <span id="lines-warn" style="font-size:.75em;margin-left:4px"></span>

    <div class="sep"></div>
    <label>Grep&nbsp;:</label>
    <input type="text" name="filter" id="filterInput" value="<%= escapeHtml(filter) %>" placeholder="keyword..." style="width:160px"/>
    <label style="margin-left:4px;font-size:.82em;cursor:pointer" title="Interpret the search as a Java regular expression (java.util.regex.Pattern)">
        <input type="checkbox" name="filterRegex" value="1" <%= useRegex ? "checked" : "" %> style="vertical-align:middle;margin-right:2px"/>Regex
    </label><a href="https://regex101.com/" target="_blank" rel="noopener"
       title="Test your regex online — select Java flavor"
       style="margin-left:3px;font-size:.75em;color:#6060a0;text-decoration:none;vertical-align:middle">&#x2753;</a>
    <label style="margin-left:6px;font-size:.82em;cursor:pointer" title="Match case (unchecked = case-insensitive)">
        <input type="checkbox" name="filterCase" value="1" <%= caseSensitive ? "checked" : "" %> style="vertical-align:middle;margin-right:2px"/>Case
    </label>

    <div class="sep"></div>
    <label>Auto-refresh&nbsp;:</label>
    <select name="refresh" id="refreshSelect">
        <option value="0"   <%= refreshSec==0   ?" selected":"" %>>Off</option>
        <option value="5"  <%= refreshSec==5  ?" selected":"" %>>5 s</option>
        <option value="15"  <%= refreshSec==15  ?" selected":"" %>>15 s</option>
        <option value="30"  <%= refreshSec==30  ?" selected":"" %>>30 s</option>
        <option value="60"  <%= refreshSec==60  ?" selected":"" %>>1 min</option>
        <option value="120" <%= refreshSec==120 ?" selected":"" %>>2 min</option>
    </select>

    <button type="submit" class="btn btn-apply">Apply</button>
    <button type="button" class="btn btn-bottom" onclick="scrollToBottom()">&#8595; Bottom</button>
    <a class="btn" style="background:#1e2e1e;color:#80c080;text-decoration:none"
       href="<%= escapeHtml(selfUrl) %>?logPath=<%= java.net.URLEncoder.encode(logPath, "UTF-8") %>&download=1">&#11015; Download</a>

</form>
</div>

<!-- Custom path bar -->
<div id="customPathBar" style="display:none;background:#1a1a2c;border-bottom:1px solid #2e2e42;padding:4px 8px;flex-shrink:0;align-items:center;gap:6px;font-size:.83em">
    <label style="color:#9090cc">Path&nbsp;:</label>
    <input type="text" id="customPathInput" placeholder="/opt/tomcat/logs/catalina.out" style="width:380px"/>
    <button class="btn btn-apply" onclick="goCustomPath()">OK</button>
    <span style="color:#505070">Absolute path on the server</span>
</div>

<!-- ================================================================ -->
<!-- CONTENT — LOGS TAB                                               -->
<!-- ================================================================ -->
<div id="log-wrap" style="<%= activeTab.equals("server") ? "display:none" : "" %>">
<div id="log-scroll">
<div id="log-content">
<%
if (logErrorMsg != null) {
    out.print("<div class=\"msg-error\">&#9888; " + escapeHtml(logErrorMsg) + "</div>");
} else if (logLines.isEmpty()) {
    out.print("<div class=\"msg-empty\">"
        + (!filter.isEmpty()
            ? "No lines match the filter: <strong>" + escapeHtml(filter) + "</strong>"
            : "Empty file.")
        + "</div>");
} else {
    boolean hasFilter = !filter.isEmpty();
    for (int i = 0; i < logLines.size(); i++) {
        String line      = logLines.get(i);
        String displayed = stripAnsi(line);
        String html;
        if (!hasFilter) {
            html = escapeHtml(displayed);
        } else if (filterPat != null) {
            html = highlightAndEscapeRegex(displayed, filterPat);
        } else if (caseSensitive) {
            html = highlightAndEscapeCS(displayed, filter);
        } else {
            html = highlightAndEscape(displayed, filter);
        }
        out.print("<span class=\"ll " + getLineClass(line) + "\">" + html + "</span>\n");
    }
}
%>
</div>
</div>
</div>

<!-- ================================================================ -->
<!-- CONTENT — SERVER TAB                                             -->
<!-- ================================================================ -->
<div id="server-wrap" style="<%= activeTab.equals("server") ? "display:flex" : "display:none" %>">

    <!-- Flash messages -->
    <%
    if ("reload_pending".equals(flash)) { %>
    <div class="flash flash-info" id="reload-flash">
        &#9881; Reloading webapp...
        <span id="reload-done-msg" style="display:none;color:#80f0a0"> &#10003; Webapp reloaded successfully!</span>
    </div>
    <% } else if (flash.startsWith("reload_err:") || flash.startsWith("ERR:")) { %>
    <div class="flash flash-err">&#10005; Reload error: <%= escapeHtml(java.net.URLDecoder.decode(flash.replaceFirst("^reload_err:", ""), "UTF-8")) %></div>
    <% } else if (flash.startsWith("expire_ok:")) {
        String expiredCount = flash.substring("expire_ok:".length()); %>
    <div class="flash flash-ok">&#10003; <%= escapeHtml(expiredCount) %> session(s) expired successfully.</div>
    <% } else if ("expire_err".equals(flash)) { %>
    <div class="flash flash-err">&#10005; Could not expire sessions (reflection failed).</div>
    <% } else if (flash.startsWith("cleanTomcat:")) {
        try { String[] p = flash.split(":"); %>
    <div class="flash flash-ok">&#10003; Tomcat temp cleared: <strong><%= escapeHtml(p[1]) %></strong> file(s) deleted, <strong><%= fmtSize(Long.parseLong(p[2])) %></strong> freed.</div>
    <% } catch (Exception ignore) { } %>
    <% } else if (flash.startsWith("cleanWebappTemp:")) {
        try { String[] p = flash.split(":"); %>
    <div class="flash flash-ok">&#10003; Webapp work dir cleared: <strong><%= escapeHtml(p[1]) %></strong> file(s) deleted, <strong><%= fmtSize(Long.parseLong(p[2])) %></strong> freed. JSPs will be recompiled on next request.</div>
    <% } catch (Exception ignore) { } %>
    <% } %>

    <!-- JVM Memory -->
    <div class="card">
        <h3>&#129504; JVM Memory</h3>
        <div class="mem-bar">
            <div class="mem-fill <%= memPct < 70 ? "mem-ok" : memPct < 85 ? "mem-warn" : "mem-crit" %>"
                 style="width:<%= memPct %>%"></div>
        </div>
        <div class="mem-label">
            <span>Used: <strong style="color:#e0e0e0"><%= fmtSize(memUsed) %></strong></span>
            <span><%= memPct %>% of max</span>
            <span>Max: <strong style="color:#e0e0e0"><%= fmtSize(memMax) %></strong></span>
        </div>
        <div style="margin-top:8px">
            <div class="info-row"><span class="info-label">Heap committed</span><span class="info-val"><%= fmtSize(memTotal) %></span></div>
            <div class="info-row"><span class="info-label">Heap free</span><span class="info-val"><%= fmtSize(memFree) %></span></div>
            <div class="info-row"><span class="info-label">Heap max (Xmx)</span><span class="info-val"><%= fmtSize(memMax) %></span></div>
            <div class="info-row"><span class="info-label">Active threads</span><span class="info-val"><%= Thread.getAllStackTraces().size() %></span></div>
        </div>

        <!-- Metaspace (non-heap) -->
        <% if (metaUsed >= 0) { %>
        <div style="margin-top:10px;border-top:1px solid #2e2e42;padding-top:10px">
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">Metaspace (non-heap)</div>
            <% if (metaMax > 0) {
                int metaPct = (int)(metaUsed * 100L / metaMax); %>
            <div class="mem-bar" style="margin-bottom:4px">
                <div class="mem-fill <%= metaPct < 70 ? "mem-ok" : metaPct < 85 ? "mem-warn" : "mem-crit" %>"
                     style="width:<%= metaPct %>%"></div>
            </div>
            <div class="mem-label">
                <span>Used: <strong style="color:#e0e0e0"><%= fmtSize(metaUsed) %></strong></span>
                <span><%= metaPct %>% of max</span>
                <span>Max: <strong style="color:#e0e0e0"><%= fmtSize(metaMax) %></strong></span>
            </div>
            <% } else { %>
            <div class="info-row">
                <span class="info-label">Used</span>
                <span class="info-val"><%= fmtSize(metaUsed) %> <span style="color:#505070;font-size:.8em">(unlimited)</span></span>
            </div>
            <% } %>
        </div>
        <% } %>

        <!-- GC stats -->
        <% if (gcBeans != null && !gcBeans.isEmpty()) { %>
        <div style="margin-top:10px;border-top:1px solid #2e2e42;padding-top:10px">
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">Garbage Collection</div>
            <% for (java.lang.management.GarbageCollectorMXBean gc : gcBeans) {
                long gcCount = gc.getCollectionCount();
                long gcTime  = gc.getCollectionTime(); // ms, -1 if not supported %>
            <div class="info-row">
                <span class="info-label" style="font-size:.8em"><%= escapeHtml(gc.getName()) %></span>
                <span class="info-val">
                    <% if (gcCount >= 0) { %><%= gcCount %> run<%= gcCount > 1 ? "s" : "" %><% } else { %>n/a<% } %>
                    <% if (gcTime >= 0) { %> &mdash; <span style="color:#a0a0c0"><%= gcTime %>ms</span><% } %>
                </span>
            </div>
            <% } %>
        </div>
        <% } %>
    </div>

    <!-- CPU & RAM physique -->
    <div class="card">
        <h3>&#9881; CPU</h3>

        <% if (loadPct >= 0) { %>
        <div class="mem-label" style="margin-bottom:3px">
            <span>System load (1 min)&nbsp;: <strong style="color:#e0e0e0"><%= String.format("%.2f", sysLoadAvg) %></strong></span>
            <span><strong style="color:<%= loadPct < 70 ? "#80f080" : loadPct < 85 ? "#ffaa44" : "#ff7070" %>"><%= loadPct %>%</strong></span>
        </div>
        <div class="mem-bar">
            <div class="mem-fill <%= loadPct < 70 ? "mem-ok" : loadPct < 85 ? "mem-warn" : "mem-crit" %>"
                 style="width:<%= loadPct %>%"></div>
        </div>
        <div class="mem-label"><span style="color:#5a5a70;font-size:.75em">0 = idle &nbsp;|&nbsp; <%= cpuCores %>.0 = all cores saturated</span></div>
        <% } else { %>
        <div style="color:#505070;font-size:.82em;margin-bottom:6px">CPU load: not available (Windows or unsupported JVM)</div>
        <% } %>

        <div style="margin-top:8px">
            <div class="info-row"><span class="info-label">Available cores</span><span class="info-val"><%= cpuCores %></span></div>
            <% if (sysLoadAvg >= 0) { %>
            <div class="info-row"><span class="info-label">Load avg (1 min)</span><span class="info-val"><%= String.format("%.2f", sysLoadAvg) %> / <%= cpuCores %>.00</span></div>
            <% } %>
            <% if (processCpuTimeNs >= 0) { %>
            <div class="info-row"><span class="info-label">JVM CPU time (cumul.)</span><span class="info-val"><%= escapeHtml(processCpuTimeStr) %></span></div>
            <% } %>
        </div>

        <!-- Physical RAM — in the same card for a single at-a-glance view -->
        <div style="border-top:1px solid #2e2e42;margin-top:12px;padding-top:10px">
        <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">&#128190; Physical RAM</div>
        <% if (physMemPct >= 0) { %>
        <div class="mem-label" style="margin-bottom:3px">
            <span>Used: <strong style="color:#e0e0e0"><%= fmtSize(physMemUsed) %></strong></span>
            <span><strong style="color:<%= physMemPct < 70 ? "#80f080" : physMemPct < 85 ? "#ffaa44" : "#ff7070" %>"><%= physMemPct %>%</strong></span>
            <span>Total: <strong style="color:#e0e0e0"><%= fmtSize(physMemTotal) %></strong></span>
        </div>
        <div class="mem-bar">
            <div class="mem-fill <%= physMemPct < 70 ? "mem-ok" : physMemPct < 85 ? "mem-warn" : "mem-crit" %>"
                 style="width:<%= physMemPct %>%"></div>
        </div>
        <div style="margin-top:6px">
            <div class="info-row"><span class="info-label">Free RAM</span><span class="info-val"><%= fmtSize(physMemFree) %></span></div>
            <% if (swapTotal > 0) { %>
            <div class="info-row">
                <span class="info-label">Swap used</span>
                <span class="info-val" style="<%= swapPct > 50 ? "color:#ffaa44" : "" %>">
                    <%= fmtSize(swapUsed) %> / <%= fmtSize(swapTotal) %><% if (swapPct >= 0) { %> (<%= swapPct %>%)<% } %>
                </span>
            </div>
            <% } else if (swapTotal == 0) { %>
            <div class="info-row"><span class="info-label">Swap</span><span class="info-val" style="color:#505070">None</span></div>
            <% } %>
        </div>
        <% } else { %>
        <div style="color:#505070;font-size:.82em">Not available (non-Oracle JVM or restricted access)</div>
        <% } %>
        </div>

        <!-- Stats connecteurs HTTP Tomcat -->
        <% if (!httpConnectors.isEmpty()) { %>
        <div style="border-top:1px solid #2e2e42;margin-top:12px;padding-top:10px">
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">&#127760; HTTP Connectors</div>
            <% for (Object[] hc : httpConnectors) {
                String  hcName    = (String)  hc[0];
                long    hcReq     = ((Long)   hc[1]).longValue();
                long    hcErr     = ((Long)   hc[2]).longValue();
                long    hcRcv     = ((Long)   hc[3]).longValue();
                long    hcSent    = ((Long)   hc[4]).longValue();
                long    hcTime    = ((Long)   hc[5]).longValue(); // ms total
                int     hcErrPct  = hcReq > 0 ? (int)(hcErr * 100L / hcReq) : 0;
                long    hcAvgMs   = hcReq > 0 ? hcTime / hcReq : 0;
            %>
            <div style="margin-bottom:6px">
                <div style="font-size:.78em;color:#9090b0;margin-bottom:3px"><%= escapeHtml(hcName) %></div>
                <div class="info-row"><span class="info-label">Total requests</span><span class="info-val"><%= hcReq %></span></div>
                <div class="info-row">
                    <span class="info-label">Errors</span>
                    <span class="info-val" style="<%= hcErrPct > 5 ? "color:#ff7070" : hcErrPct > 1 ? "color:#ffaa44" : "" %>">
                        <%= hcErr %><% if (hcReq > 0) { %> (<%= hcErrPct %>%)<% } %>
                    </span>
                </div>
                <div class="info-row"><span class="info-label">Received / Sent</span><span class="info-val"><%= fmtSize(hcRcv) %> / <%= fmtSize(hcSent) %></span></div>
                <div class="info-row"><span class="info-label">Avg time/req</span><span class="info-val"><%= hcAvgMs %>ms</span></div>
            </div>
            <% } %>
        </div>
        <% } %>

    </div>

    <!-- Stockage & Nettoyage -->
    <div class="card">
        <h3>&#128190; Storage &amp; Cleanup</h3>

        <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Disk space</div>
        <% if (diskEntries.isEmpty()) { %>
        <div style="color:#505070;font-size:.82em;margin-bottom:12px">Not available (Java &lt; 1.6 or restricted access).</div>
        <% } %>
        <% for (int _i = 0; _i < diskEntries.size(); _i++) {
            Object[] de  = diskEntries.get(_i);
            String  dl   = (String)  de[0];
            String  dp   = (String)  de[1];
            long    dtot = ((Long)    de[2]).longValue();
            long    duse = ((Long)    de[3]).longValue();
            long    dusd = ((Long)    de[4]).longValue();
            int     dpct = ((Integer) de[5]).intValue();
        %>
        <div style="margin-bottom:10px">
            <div class="mem-label" style="margin-bottom:3px">
                <span>
                    <strong style="color:#c0c0e0"><%= escapeHtml(dl) %></strong>
                    <span style="color:#505070;font-size:.8em">&nbsp;<%= escapeHtml(dp) %></span>
                </span>
                <span><strong style="color:<%= dpct < 70 ? "#80f080" : dpct < 85 ? "#ffaa44" : "#ff7070" %>"><%= dpct %>%</strong></span>
            </div>
            <div class="mem-bar">
                <div class="mem-fill <%= dpct < 70 ? "mem-ok" : dpct < 85 ? "mem-warn" : "mem-crit" %>"
                     style="width:<%= dpct %>%"></div>
            </div>
            <div class="mem-label">
                <span>Used: <strong style="color:#e0e0e0"><%= fmtSize(dusd) %></strong></span>
                <span>Free: <strong style="color:#e0e0e0"><%= fmtSize(duse) %></strong></span>
                <span>Total: <strong style="color:#e0e0e0"><%= fmtSize(dtot) %></strong></span>
            </div>
        </div>
        <% } %>

        <!-- Nettoyage Tomcat temp -->
        <div style="border-top:1px solid #2e2e42;padding-top:12px;margin-top:4px;display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start">
            <div style="flex:1;min-width:260px">
                <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Tomcat temp/ cleanup</div>
                <% for (int _i = 0; _i < TOMCAT_TEMP_DIRS.length; _i++) {
                    File td = new File(TOMCAT_TEMP_DIRS[_i]); %>
                <div class="info-row" style="<%= !td.exists() ? "opacity:.35" : "" %>">
                    <span class="info-label" style="font-size:.8em"><%= escapeHtml(TOMCAT_TEMP_DIRS[_i]) %>/</span>
                    <span class="info-val">
                        <% if (!td.exists()) { %>n/a
                        <% } else { %><%= fmtSize(tomcatDirSizes[_i]) %><% } %>
                    </span>
                </div>
                <% } %>
                <div style="margin-top:6px;font-size:.82em;color:#a0a0c0">
                    Total: <strong style="color:<%= tomcatTempSz > 0 ? "#ffcc80" : "#505070" %>"><%= fmtSize(tomcatTempSz) %></strong>
                </div>
            </div>
            <div style="align-self:flex-end;padding-bottom:2px">
                <form method="post" action="<%= escapeHtml(selfUrl) %>"
                      onsubmit="return confirm('Clear Tomcat temp/ and tmp/ directories?\n\nEstimated size: <%= fmtSize(tomcatTempSz) %>\n\nDeleted files cannot be recovered.');">
                    <input type="hidden" name="action" value="cleanTomcatTemp"/>
                    <input type="hidden" name="currentTab" value="server"/>
                    <input type="hidden" name="_csrf" value="<%= escapeHtml(csrfToken) %>"/>
                    <button type="submit" class="btn-warn-action"
                            <%= tomcatTempSz == 0 ? "disabled style=\"opacity:.4;cursor:default\"" : "" %>>
                        &#128465; Clear<% if (tomcatTempSz > 0) { %> (<%= fmtSize(tomcatTempSz) %>)<% } %>
                    </button>

                </form>
            </div>
        </div>

        <!-- Webapp work dir cleanup (compiled JSP classes) -->
        <% if (webappTempDir != null) { %>
        <div style="border-top:1px solid #2e2e42;padding-top:12px;margin-top:4px;display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start">
            <div style="flex:1;min-width:260px">
                <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">
                    Webapp work/ cleanup
                    <% if (webappTempIsDefault) { %>
                    <span style="font-size:.85em;font-weight:normal;color:#505070;text-transform:none;letter-spacing:0">(default Tomcat directory)</span>
                    <% } else { %>
                    <span style="font-size:.85em;font-weight:normal;color:#ffaa44;text-transform:none;letter-spacing:0">&#9888; custom directory</span>
                    <% } %>
                </div>
                <div class="info-row">
                    <span class="info-label" style="font-size:.8em"><%= escapeHtml(webappTempDir.getAbsolutePath()) %></span>
                    <span class="info-val"><%= fmtSize(webappTempSz) %></span>
                </div>
                <div style="margin-top:6px;font-size:.78em;color:#606070">
                    Contains compiled JSP .class files. Safe to delete&nbsp;— Tomcat recompiles JSPs automatically on the next request.
                </div>
            </div>
            <div style="align-self:flex-end;padding-bottom:2px">
                <form method="post" action="<%= escapeHtml(selfUrl) %>"
                      onsubmit="return confirm('Clear the webapp work directory?\n\nEstimated size: <%= fmtSize(webappTempSz) %>\n\nJSPs will be recompiled automatically on the next request.\nDeleted files cannot be recovered.');">
                    <input type="hidden" name="action" value="cleanWebappTemp"/>
                    <input type="hidden" name="currentTab" value="server"/>
                    <input type="hidden" name="_csrf" value="<%= escapeHtml(csrfToken) %>"/>
                    <button type="submit" class="btn-warn-action"
                            <%= webappTempSz == 0 ? "disabled style=\"opacity:.4;cursor:default\"" : "" %>>
                        &#128465; Clear<% if (webappTempSz > 0) { %> (<%= fmtSize(webappTempSz) %>)<% } %>
                    </button>

                </form>
            </div>
        </div>
        <% } %>
    </div>

    <!-- System info -->
    <div class="card">
        <h3>&#127758; System</h3>
        <div class="info-row"><span class="info-label">Server</span><span class="info-val"><%= escapeHtml(tomcatVersion) %></span></div>
        <div class="info-row"><span class="info-label">JVM</span><span class="info-val"><%= escapeHtml(jvmVersion) %></span></div>
        <div class="info-row"><span class="info-label">JVM vendor</span><span class="info-val"><%= escapeHtml(jvmVendor) %></span></div>
        <div class="info-row"><span class="info-label">OS</span><span class="info-val"><%= escapeHtml(osName + " " + osVersion) %></span></div>
        <div class="info-row"><span class="info-label">Architecture</span><span class="info-val"><%= escapeHtml(osArch) %></span></div>
        <div class="info-row"><span class="info-label">JVM uptime</span><span class="info-val"><%= escapeHtml(jvmUptime) %></span></div>
        <div class="info-row"><span class="info-label">CATALINA_HOME</span><span class="info-val" style="font-size:.8em"><%= escapeHtml(catalinaHome) %></span></div>
    </div>

    <!-- Webapp -->
    <div class="card" style="flex:1 1 100%;max-width:100%">
        <h3>&#128230; Webapp</h3>
        <div class="info-row"><span class="info-label">Context path</span><span class="info-val"><%= escapeHtml(contextPath.isEmpty() ? "/" : contextPath) %></span></div>
        <div class="info-row"><span class="info-label">Directory</span><span class="info-val" style="font-size:.8em"><%= escapeHtml(docRoot != null ? docRoot : "?") %></span></div>
        <div class="info-row">
            <span class="info-label">Active sessions</span>
            <span class="info-val" style="<%= sessionCount > 0 ? "color:#80f0a0" : "color:#c8c8d4" %>">
                <%= sessionCount >= 0 ? String.valueOf(sessionCount) : "<span style='color:#7070a0'>unavailable</span>" %>
            </span>
        </div>
        <% if (sessionCount >= 0) { %>
        <div style="margin-top:10px">
            <form method="post" action="<%= escapeHtml(selfUrl) %>"
                  onsubmit="return confirm('Expire all sessions? All users will be logged out.');">
                <input type="hidden" name="action" value="expireSessions"/>
                <input type="hidden" name="currentTab" value="server"/>
                <input type="hidden" name="_csrf" value="<%= escapeHtml(csrfToken) %>"/>
                <button type="submit" class="btn-warn-action">
                    &#9201; Expire all sessions
                    <% if (sessionCount > 0) { %> (<%= sessionCount %>)<% } %>
                </button>
            </form>
        </div>
        <% } %>

        <!-- Webapps deployed on this Tomcat -->
        <% if (!deployedWebapps.isEmpty()) { %>
        <div style="border-top:1px solid #2e2e42;margin-top:12px;padding-top:10px">
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">
                Deployed webapps
                <span style="color:#505070;font-weight:normal;font-size:.95em">(<%= deployedWebapps.size() %>)</span>
            </div>
            <% for (int _wi = 0; _wi < deployedWebapps.size(); _wi++) {
                String[] wa = deployedWebapps.get(_wi);
                boolean isCurrent = wa[0].equals(contextPath.isEmpty() ? "/" : contextPath);
                boolean isRunning = "STARTED".equals(wa[2]);
            %>
            <div class="info-row webapp-extra-row" style="<%= isCurrent ? "background:#1a1a30;border-radius:3px;padding:1px 3px" : "" %><%= _wi >= 10 ? "display:none;" : "" %>">
                <span class="info-label" style="font-size:.82em;font-family:Consolas,monospace"><%= escapeHtml(wa[0]) %></span>
                <span class="info-val" style="font-size:.8em;display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                    <span>
                        <span style="color:<%= isRunning ? "#80f0a0" : "#ff7070" %>">&#9679;</span>
                        <%= escapeHtml(wa[2]) %>
                        <% if (isCurrent) { %> <span style="color:#6060a0;font-size:.85em">(this webapp)</span><% } %>
                    </span>
                    <% if (isRunning) { %>
                    <button type="button"
                            data-webapp-path="<%= escapeHtml(wa[0]) %>"
                            onclick="openReloadModal(this.dataset.webappPath)"
                            style="background:#3a1a1a;border:1px solid #7a3a3a;color:#ff9090;font-size:.7em;padding:1px 7px;border-radius:3px;cursor:pointer;white-space:nowrap;line-height:1.6">
                        &#9881; Reload
                    </button>
                    <form method="post" action="<%= escapeHtml(selfUrl) %>" style="display:inline"
                          onsubmit="return confirm('Expire all sessions of ' + this.querySelector('[name=expireTarget]').value + '?\nAll users of this webapp will be logged out.');">
                        <input type="hidden" name="action" value="expireSessions"/>
                        <input type="hidden" name="currentTab" value="server"/>
                        <input type="hidden" name="_csrf" value="<%= escapeHtml(csrfToken) %>"/>
                        <input type="hidden" name="expireTarget" value="<%= escapeHtml(wa[0]) %>"/>
                        <button type="submit"
                                style="background:#2a2a1a;border:1px solid #6a6a2a;color:#e0d080;font-size:.7em;padding:1px 7px;border-radius:3px;cursor:pointer;white-space:nowrap;line-height:1.6">
                            &#9201; Expire sessions
                        </button>
                    </form>
                    <% } %>
                </span>
            </div>
            <% } %>
            <% if (deployedWebapps.size() > 10) { %>
            <div id="webapp-more-btn-wrap" style="margin-top:5px">
                <button type="button" onclick="document.querySelectorAll('.webapp-extra-row').forEach(function(el){ el.style.removeProperty('display'); });document.getElementById('webapp-more-btn-wrap').style.display='none';" style="background:none;border:none;color:#8080cc;font-size:.8em;cursor:pointer;padding:0;text-decoration:underline">
                    &#9660; Show <%= deployedWebapps.size() - 10 %> more webapp(s)
                </button>
            </div>
            <% } %>
        </div>
        <% } %>
    </div>

    <!-- Thread dump -->
    <div class="card" style="flex:1 1 100%;max-width:100%">
        <h3>&#129525; Thread Dump</h3>
        <p style="color:#7070a0;font-size:.82em;margin-bottom:8px">
            Captures the state of all JVM threads. Useful to diagnose blocked requests or deadlocks.
        </p>
        <button class="btn btn-apply" onclick="loadThreadDump()">Generate thread dump</button>
        <button class="btn" style="background:#2a2a3a;color:#8080aa;margin-left:6px" onclick="copyThreadDump()">Copy</button>
        <pre id="thread-dump-out"></pre>
    </div>

    <!-- Modal thread dump -->
    <div id="td-modal">
        <div id="td-modal-inner">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
                <strong style="color:#d0d0f0">&#129525; Thread Dump</strong>
                <button class="btn" style="background:#2a2a3a;color:#8080aa" onclick="closeTdModal()">&#x2715; Close</button>
            </div>
            <div id="td-modal-meta" style="font-size:.78em;color:#6060a0;margin-bottom:6px"></div>
            <pre id="td-modal-out"></pre>
        </div>
    </div>

    <!-- Journal d'audit -->
    <div class="card" style="flex:1 1 100%;max-width:100%">
        <h3>&#128221; Audit log</h3>
        <p style="color:#7070a0;font-size:.82em;margin-bottom:8px">
            Recent actions on this instance (reset on Tomcat restart).
        </p>
        <% if (auditEntries.isEmpty()) { %>
        <div style="color:#505070;font-size:.82em">No actions recorded in this Tomcat session.</div>
        <% } else { %>
        <div style="max-height:200px;overflow-y:auto">
            <% for (String entry : auditEntries) { %>
            <div class="info-row" style="font-size:.8em;font-family:Consolas,monospace">
                <span style="color:#a0a0c0"><%= escapeHtml(entry) %></span>
            </div>
            <% } %>
        </div>
        <% } %>
    </div>

    <!-- System properties & environment variables (collapsed by default) -->
    <div class="card" style="flex:1 1 100%;max-width:100%">
        <h3 style="cursor:pointer;user-select:none" onclick="toggleEnvCard(this)">
            <span id="env-arrow">&#9654;</span> Properties &amp; Environment
            <span style="font-size:.72em;font-weight:normal;color:#5a5a80;margin-left:8px">click to expand</span>
        </h3>
        <div id="env-card-body" style="display:none;margin-top:10px">
            <input type="text" id="env-filter" placeholder="Filter (key or value)..."
                   oninput="filterEnvTable()"
                   style="width:100%;margin-bottom:10px;background:#12121a;border:1px solid #2e2e42;color:#d0d0e8;padding:4px 8px;border-radius:4px;font-family:inherit;font-size:.83em"/>

            <!-- System Properties -->
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">JVM Properties (<%= System.getProperties().size() %>)</div>
            <div style="overflow-x:auto;margin-bottom:16px">
            <table id="sysprops-table" style="width:100%;border-collapse:collapse;font-size:.78em">
            <% for (java.util.Map.Entry<?,?> e : new java.util.TreeMap<>(System.getProperties()).entrySet()) {
                String k = String.valueOf(e.getKey());
                String v = String.valueOf(e.getValue());
                // Mask sensitive values
                boolean sensitive = SENSITIVE_KEY_PAT.matcher(k).matches();
                String display = sensitive ? "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" : v;
            %>
            <tr class="env-row" data-key="<%= escapeHtml(k.toLowerCase()) %>" data-val="<%= sensitive ? "" : escapeHtml(v.toLowerCase()) %>">
                <td style="padding:2px 12px 2px 0;color:#8080cc;vertical-align:top;white-space:nowrap"><%= escapeHtml(k) %></td>
                <td style="padding:2px 0;color:<%= sensitive ? "#505070" : "#c0c0e0" %>;word-break:break-all;min-width:180px"><%= escapeHtml(display) %></td>
            </tr>
            <% } %>
            </table>
            </div>

            <!-- Environment Variables -->
            <div style="font-size:.78em;font-weight:bold;color:#8080cc;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">Variables d'environnement (<%= System.getenv().size() %>)</div>
            <div style="overflow-x:auto">
            <table id="envvars-table" style="width:100%;border-collapse:collapse;font-size:.78em">
            <% for (java.util.Map.Entry<String,String> e : new java.util.TreeMap<>(System.getenv()).entrySet()) {
                String k = e.getKey();
                String v = e.getValue() != null ? e.getValue() : "";
                boolean sensitive = SENSITIVE_KEY_PAT.matcher(k).matches();
                String display = sensitive ? "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" : v;
            %>
            <tr class="env-row" data-key="<%= escapeHtml(k.toLowerCase()) %>" data-val="<%= sensitive ? "" : escapeHtml(v.toLowerCase()) %>">
                <td style="padding:2px 12px 2px 0;color:#8080cc;vertical-align:top;white-space:nowrap"><%= escapeHtml(k) %></td>
                <td style="padding:2px 0;color:<%= sensitive ? "#505070" : "#c0c0e0" %>;word-break:break-all;min-width:180px"><%= escapeHtml(display) %></td>
            </tr>
            <% } %>
            </table>
            </div>
        </div>
    </div>

</div>

<!-- ================================================================ -->
<!-- WEBAPP RELOAD CONFIRMATION MODAL                                  -->
<!-- ================================================================ -->
<div id="reload-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:9000;align-items:center;justify-content:center" onclick="if(event.target===this)closeReloadModal()">
    <div style="background:#14142a;border:1px solid #6a2020;border-radius:8px;max-width:500px;width:92%;padding:24px;box-shadow:0 8px 32px rgba(0,0,0,.9)">
        <h3 style="margin:0 0 12px;color:#e08080;font-size:1em">&#9888; Webapp Reload</h3>
        <div style="margin-bottom:14px;font-size:.85em;color:#a0a0c0">
            Webapp&nbsp;: <strong id="reload-modal-path" style="color:#c8c8ff;font-family:Consolas,monospace"></strong>
        </div>
        <div class="danger-box">
            <strong>&#9888; Before reloading:</strong><br>
            &bull; All <strong>user sessions will be lost</strong> (all users will be logged out)<br>
            &bull; <strong>In-flight requests will be interrupted</strong><br>
            &bull; The operation typically takes <strong>10 to 30 seconds</strong><br>
            &bull; <strong>No files are deleted</strong> — equivalent to the Tomcat Manager "Reload" button
        </div>
        <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:18px">
            <button type="button" onclick="closeReloadModal()" style="background:#2a2a3a;border:1px solid #4a4a6a;color:#a0a0c0;padding:7px 18px;border-radius:4px;cursor:pointer;font-size:.88em">
                Cancel
            </button>
            <form id="reload-modal-form" method="post" action="<%= escapeHtml(selfUrl) %>" style="display:inline" onsubmit="startReloadPolling()">
                <input type="hidden" name="action" value="reload"/>
                <input type="hidden" name="currentTab" value="server"/>
                <input type="hidden" name="_csrf" value="<%= escapeHtml(csrfToken) %>"/>
                <input type="hidden" name="reloadTarget" id="reload-modal-target" value=""/>
                <button type="submit" class="btn-danger">&#9661; Reload now</button>
            </form>
        </div>
    </div>
</div>

<!-- ================================================================ -->
<!-- RELOAD OVERLAY                                                    -->
<!-- ================================================================ -->
<div id="reload-overlay">
    <div class="spinner"></div>
    <div id="reload-msg">Reloading webapp...</div>
    <div id="reload-elapsed">0s</div>
    <div style="color:#505070;font-size:.8em;margin-top:8px">The page will reload automatically</div>
</div>

<!-- ================================================================ -->
<!-- STATUS BAR                                                        -->
<!-- ================================================================ -->
<div id="statusbar">
    <div class="st-left">
        <% if (activeTab.equals("logs")) { %>
        <span><b><%= logLines.size() %></b> line<%= logLines.size() > 1 ? "s" : "" %><% if (!filter.isEmpty()) { %> (filtered)<% } %></span>
        <span>File: <b><%
            if (fileSize < 1024L)           out.print(fileSize + " B");
            else if (fileSize < 1048576L)   out.print((fileSize/1024) + " KB");
            else                            out.print((fileSize/1048576) + " MB");
        %></b></span>
        <span>Modified: <%= lastModStr %></span>
        <% } else { %>
        <span>Memory: <b><%= fmtSize(memUsed) %> / <%= fmtSize(memMax) %></b> (<%= memPct %>%)</span>
        <span>Sessions: <b><%= sessionCount >= 0 ? String.valueOf(sessionCount) : "?" %></b></span>
        <% } %>
        <span>Loaded: <%= nowStr %></span>
    </div>
    <div id="countdown-wrap" style="color:#6060a0">
        <% if (refreshSec > 0 && activeTab.equals("logs")) { %>
        Refresh in <span id="countdown"><%= refreshSec %></span>s
        &nbsp;<button class="btn" style="background:#1a1a2a;color:#606080;padding:1px 5px;font-size:.75em"
               onclick="cancelRefresh()">&#10005;</button>
        <% } %>
    </div>
</div>

<!-- ================================================================ -->
<!-- JAVASCRIPT                                                        -->
<!-- ================================================================ -->
<script>
var csrfToken  = '<%= escapeHtml(csrfToken) %>';
var currentTab = '<%= activeTab %>';
var refreshTimer = null;
var refreshSec   = <%= refreshSec %>;

// ---- Tab navigation ----
function switchTab(tab) {
    // Preserve log parameters in URL
    var url = new URL(window.location.href);
    url.searchParams.set('tab', tab);
    // Remove flash messages on tab switch
    url.searchParams.delete('flash');
    window.location.href = url.toString();
}

// ---- Initial display ----
function updateLinesWarn(v) {
    var n = parseInt(v, 10);
    var w = document.getElementById('lines-warn');
    if (!w) return;
    if (isNaN(n) || n <= 1000) {
        w.textContent = '';
    } else if (n <= 2000) {
        w.style.color = '#ffaa44';
        w.textContent = '\u26A0 Slower display (' + n + ' lines)';
    } else {
        w.style.color = '#ff7070';
        w.textContent = '\u26A0 Likely browser slowdown beyond 2000 lines';
    }
}

document.addEventListener('DOMContentLoaded', function() {
    updateLinesWarn(<%= numLines %>);

    if (currentTab === 'logs') {
        <% if (filter.isEmpty()) { %>scrollToBottom();<% } %>
    }

    // If reload is pending: start polling
    <% if ("reload_pending".equals(flash)) { %>
    startReloadPolling();
    <% } %>
});

// ---- Auto-refresh (logs tab) ----
(function() {
    if (refreshSec <= 0 || currentTab !== 'logs') return;
    var countdown = refreshSec;
    var el = document.getElementById('countdown');
    refreshTimer = setInterval(function() {
        countdown--;
        if (el) el.textContent = countdown;
        if (countdown <= 0) { clearInterval(refreshTimer); reloadLogs(); }
    }, 1000);
    // Pause if filter is focused
    var fi = document.getElementById('filterInput');
    if (fi) fi.addEventListener('focus', function() { cancelRefresh(); });
})();

function cancelRefresh() {
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    var el = document.getElementById('countdown-wrap');
    if (el) el.innerHTML = '<span style="color:#404060">Auto-refresh cancelled</span>';
    var sel = document.getElementById('refreshSelect');
    if (sel) sel.value = '0';
}

function reloadLogs() {
    var scr = document.getElementById('log-scroll');
    var atBottom = scr && scr.scrollTop + scr.clientHeight >= scr.scrollHeight - 60;
    var url = new URL(window.location.href);
    if (atBottom) url.searchParams.set('_sb', '1');
    url.searchParams.delete('flash');
    window.location.href = url.toString();
}

// ---- Scroll ----
function scrollToBottom() {
    var scr = document.getElementById('log-scroll');
    if (scr) scr.scrollTop = scr.scrollHeight;
}
// Scroll to bottom if coming from auto-reload
if (new URLSearchParams(window.location.search).get('_sb') === '1') {
    document.addEventListener('DOMContentLoaded', scrollToBottom);
}

// ---- Custom path ----
var logSelect = document.querySelector('select[name="logPath"]');
if (logSelect) {
    logSelect.addEventListener('change', function() {
        if (this.value === '') {
            var bar = document.getElementById('customPathBar');
            bar.style.display = 'flex';
        } else {
            document.getElementById('logForm').submit();
        }
    });
}
function goCustomPath() {
    var path = document.getElementById('customPathInput').value.trim();
    if (!path) return;
    var url = new URL(window.location.href);
    url.searchParams.set('tab', 'logs');
    url.searchParams.set('logPath', path);
    window.location.href = url.toString();
}

// ---- Webapp reload confirmation modal ----
function openReloadModal(contextPath) {
    document.getElementById('reload-modal-path').textContent = contextPath;
    document.getElementById('reload-modal-target').value = contextPath;
    document.getElementById('reload-modal').style.display = 'flex';
}

function closeReloadModal() {
    document.getElementById('reload-modal').style.display = 'none';
}

// ---- Post-reload polling ----
var reloadStart = null;

function startReloadPolling() {
    reloadStart = Date.now();
    var overlay = document.getElementById('reload-overlay');
    if (overlay) overlay.classList.add('active');
    // Wait 2s before polling (give time for reload to start)
    setTimeout(pollReady, 2000);

    // Also update the counter in the card
    var elapsed = 0;
    var timer = setInterval(function() {
        elapsed++;
        var el = document.getElementById('reload-elapsed');
        if (el) el.textContent = elapsed + 's';
        if (elapsed > 120) clearInterval(timer); // timeout 2min
    }, 1000);
}

function pollReady() {
    var xhr = new XMLHttpRequest();
    xhr.open('GET', '<%= escapeHtml(selfUrl) %>?_ping=1', true);
    xhr.timeout = 3000;
    xhr.onreadystatechange = function() {
        if (xhr.readyState === 4) {
            if (xhr.status === 200) {
                // Webapp is back!
                var elapsed = Math.round((Date.now() - reloadStart) / 1000);
                window.location.href = '<%= escapeHtml(selfUrl) %>?tab=server&flash=reload_ok&elapsed=' + elapsed;
            } else {
                setTimeout(pollReady, 1500);
            }
        }
    };
    xhr.onerror   = function() { setTimeout(pollReady, 1500); };
    xhr.ontimeout = function() { setTimeout(pollReady, 500); };
    xhr.send();
}

// Flash reload_ok (after webapp comes back)
<%
String elapsed = request.getParameter("elapsed");
// Security: validate elapsed is an integer
if (elapsed != null && !elapsed.matches("\\d{1,6}")) elapsed = null;
if ("reload_ok".equals(flash)) {
%>
document.addEventListener('DOMContentLoaded', function() {
    var f = document.createElement('div');
    f.className = 'flash flash-ok';
    f.style.cssText = 'flex:1 1 100%;max-width:100%';
    f.textContent = '\u2713 Webapp reloaded successfully in <%= elapsed != null ? elapsed : "?" %>s';
    var wrap = document.getElementById('server-wrap');
    if (wrap) wrap.insertBefore(f, wrap.firstChild);
});
<% } %>

// ---- Thread dump ----
function fetchThreadDump(callback) {
    var xhr = new XMLHttpRequest();
    xhr.open('POST', '<%= escapeHtml(selfUrl) %>', true);
    xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    xhr.onreadystatechange = function() {
        if (xhr.readyState === 4 && xhr.status === 200) callback(xhr.responseText);
    };
    xhr.send('action=threadDump&_csrf=' + encodeURIComponent(csrfToken));
}

function renderTdModal(text) {
    var pre  = document.getElementById('td-modal-out');
    var meta = document.getElementById('td-modal-meta');
    // Colorize deadlocks: lines starting with "*** DEADLOCK"
    var lines = text.split('\n');
    var html = '';
    var dlCount = 0;
    for (var i = 0; i < lines.length; i++) {
        var l = lines[i];
        if (l.indexOf('*** DEADLOCK') === 0) { dlCount++; }
        var safe = l.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
        if (l.indexOf('*** DEADLOCK') === 0) {
            html += '<span class="dl">' + safe + '</span>\n';
        } else {
            html += safe + '\n';
        }
    }
    pre.innerHTML = html;
    meta.textContent = dlCount > 0
        ? '\u26a0 ' + dlCount + ' deadlock(s) detected \u2014 threads in red'
        : 'No deadlock detected';
    meta.style.color = dlCount > 0 ? '#ff7070' : '#60a060';
}

function loadThreadDump() {
    var modal = document.getElementById('td-modal');
    var pre   = document.getElementById('td-modal-out');
    var meta  = document.getElementById('td-modal-meta');
    modal.style.display = 'block';
    pre.textContent = 'Generating...';
    meta.textContent = '';
    fetchThreadDump(function(text) { renderTdModal(text); });
}

function closeTdModal() {
    document.getElementById('td-modal').style.display = 'none';
}

function copyThreadDump() {
    var out = document.getElementById('thread-dump-out');
    out.style.display = 'block';
    out.textContent = 'Generating...';
    fetchThreadDump(function(text) {
        out.textContent = text;
        if (navigator.clipboard) {
            navigator.clipboard.writeText(text).then(function() {
                out.textContent = '\u2713 Copied!\n\n' + text;
            });
        }
    });
}

// ---- Logout ----
function logout() {
    var form = document.createElement('form');
    form.method = 'post';
    form.action = window.location.pathname;
    var inp = document.createElement('input');
    inp.type = 'hidden'; inp.name = 'action'; inp.value = 'logout';
    form.appendChild(inp);
    var csrfInp = document.createElement('input');
    csrfInp.type = 'hidden'; csrfInp.name = '_csrf'; csrfInp.value = csrfToken;
    form.appendChild(csrfInp);
    document.body.appendChild(form);
    form.submit();
}

// ---- Properties & Environment ----
function toggleEnvCard(h3) {
    var body  = document.getElementById('env-card-body');
    var arrow = document.getElementById('env-arrow');
    var hint  = h3.querySelector('span:last-child');
    var open  = body.style.display === 'none';
    body.style.display  = open ? '' : 'none';
    arrow.innerHTML = open ? '&#9660;' : '&#9654;';
    if (hint) hint.textContent = open ? '' : 'click to expand';
}
function filterEnvTable() {
    var q = document.getElementById('env-filter').value.toLowerCase();
    var rows = document.querySelectorAll('.env-row');
    for (var i = 0; i < rows.length; i++) {
        var r = rows[i];
        var match = !q || r.dataset.key.indexOf(q) !== -1 || r.dataset.val.indexOf(q) !== -1;
        r.style.display = match ? '' : 'none';
    }
}

// Close thread dump modal with Escape
document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape') {
        var m = document.getElementById('td-modal');
        if (m && m.style.display !== 'none') { m.style.display = 'none'; e.preventDefault(); }
    }
});
</script>

</body>
</html>
