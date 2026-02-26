# TomcatVigil

A single-file JSP dashboard for monitoring Apache Tomcat servers — no build tools, no dependencies, no installation wizard. Drop one file, get instant visibility into your server.

> **Zero-dependency** · **Single file** · **Tomcat 7–10** · **Java 8+**

---

## Screenshots

### Login page
<!-- SCREENSHOT 1: login page — capture the centered password form on the dark background -->
<!-- File: docs/screenshots/login.png -->
![Login page](docs/screenshots/login.png)

### Logs viewer
<!-- SCREENSHOT 2: Logs tab — ideally with a filter active, showing colorized log levels (ERROR in red, WARN in orange, INFO in green…) and at least one stack trace -->
<!-- File: docs/screenshots/logs.png -->
![Logs viewer](docs/screenshots/logs.png)

### Server dashboard
<!-- SCREENSHOT 3: Server tab — scroll to show several cards: JVM memory bar, CPU, the webapp list, and the Storage/Cleanup section -->
<!-- File: docs/screenshots/server.png -->
![Server dashboard](docs/screenshots/server.png)

---

## Features

### Logs tab
| Feature | Details |
|---|---|
| **File picker** | Auto-detects all `.log` / `.out` / `.txt` files in `$CATALINA_BASE/logs` |
| **Custom path** | Read any log file accessible by the Tomcat process |
| **Log-level coloring** | `FATAL`/`SEVERE` · `ERROR` · `WARN` · `INFO` · `DEBUG`/`TRACE` · stack traces |
| **Search & filter** | Case-insensitive keyword, case-sensitive, or **regex** mode with match highlighting |
| **Line count** | 10 to 5 000 lines (configurable max) |
| **Auto-refresh** | 5 s · 15 s · 30 s · 1 min · 2 min |
| **ANSI stripping** | Removes escape sequences before display and filtering |
| **Download** | Download the full raw log file in one click |

### Server tab
| Feature | Details |
|---|---|
| **JVM heap** | Used / allocated / max (Xmx) with color-coded progress bar |
| **Metaspace** | Non-heap usage and optional max |
| **GC stats** | Collection count and time per GC pool |
| **CPU** | System load average (1 min), CPU count, process CPU % |
| **System info** | OS name/version, JVM version, server uptime |
| **Deployed webapps** | Lists all contexts with their lifecycle state |
| **Active sessions** | Count of live HTTP sessions for the current webapp |
| **Webapp reload** | Triggers a hot reload (equivalent to Tomcat Manager's *Reload* button) |
| **Session invalidation** | Expires all active sessions immediately |
| **Storage cleanup** | Tomcat `temp/` + webapp `work/` directory cleanup (frees disk, forces JSP recompilation) |
| **Thread dump** | Full thread dump with deadlock detection, displayed inline with copy-to-clipboard |

### Security
- **Password protection** with rate limiting (5 failed attempts → 60-second IP lockout)
- **CSRF token** on every action (POST)
- **Path traversal protection** — log reading restricted to `$CATALINA_BASE/logs`
- **Audit log** — last 50 actions stored in memory with timestamp and client IP

---

## Installation

### Option A — Drop the file into an existing webapp (recommended)

1. Copy `tomcat-vigil.jsp` into any deployed webapp:
   ```
   $CATALINA_HOME/webapps/your-app/tomcat-vigil.jsp
   ```
2. Open your browser:
   ```
   http://your-server:8080/your-app/tomcat-vigil.jsp
   ```
3. Set a strong password (see [Configuration](#configuration)).

> **Tip:** Drop it into `webapps/ROOT/` to access it at `http://…:8080/tomcat-vigil.jsp`.

### Option B — Standalone WAR deployment

Download the pre-built `tomcat-vigil.war` from the [Releases page](../../releases), or build it yourself:

```bash
mvn package
# → target/tomcat-vigil.war
```

Place the WAR in `$CATALINA_HOME/webapps/` and access it at `http://…:8080/tomcat-vigil/`.

---

## Configuration

### Password

The password is resolved in priority order — the first non-empty value wins:

| Priority | Method | How to set |
|---|---|---|
| 1 | **JVM system property** | Add `-Dtomcatvigil.password=…` to `CATALINA_OPTS` |
| 2 | **Environment variable** | Set `TOMCATVIGIL_PASSWORD=…` in the OS / Docker / systemd |
| 3 | **Fallback value in JSP** | Edit line ~500 in `tomcat-vigil.jsp` directly |

**Option 1 — `setenv.sh` (Linux/macOS):**
```bash
# $CATALINA_HOME/bin/setenv.sh
export CATALINA_OPTS="$CATALINA_OPTS -Dtomcatvigil.password=MyStrongPassword"
```

**Option 1 — `setenv.bat` (Windows):**
```bat
rem %CATALINA_HOME%\bin\setenv.bat
set CATALINA_OPTS=%CATALINA_OPTS% -Dtomcatvigil.password=MyStrongPassword
```

**Option 2 — Environment variable (Docker example):**
```
TOMCATVIGIL_PASSWORD=MyStrongPassword
```

**Option 3 — Edit the JSP directly** (simplest for a one-off install):
```java
if (_pwd == null || _pwd.isEmpty()) _pwd = "changeit!"; // ← replace this value
```

### Other parameters

Edit these constants in the JSP (around line 503):

| Parameter | Default | Description |
|---|---|---|
| `MAX_SCAN_MB` | `20` | Maximum MB read from the end of a log file per request. Limits memory usage on large logs. |
| `MAX_LINES` | `5000` | Maximum number of lines displayed. Also caps the UI line-count selector. |

---

## Security considerations

TomcatVigil exposes sensitive information (server logs, internal metrics, thread internals) and destructive actions (webapp reload, session invalidation, file deletion). **Treat it as you would the Tomcat Manager.**

**Recommended practices:**
- Always set a strong `ACCESS_PASSWORD`.
- Restrict access at the network or HTTP-server level (firewall, reverse-proxy auth, IP whitelist).
- Do **not** deploy on a public-facing server without a reverse proxy enforcing HTTPS.
- Remove or undeploy the file when no longer needed.

### Java 17+ and strong encapsulation

On Java 17+ with strongly encapsulated modules, some features that use reflection (session count, webapp reload via `StandardContext`) may be unavailable. To re-enable them, add to `CATALINA_OPTS`:

```
--add-opens=org.apache.catalina.core/org.apache.catalina.core=ALL-UNNAMED
```

This is generally not required on standard Tomcat 9/10 distributions.

---

## Compatibility

| Tomcat | Java | Status |
|--------|------|--------|
| 7.x | 7, 8 | Supported |
| 8.x | 8, 11 | Supported |
| 9.x | 8, 11, 17, 21 | Supported ✓ |
| 10.x (jakarta) | 11, 17, 21 | Supported ✓ |

TomcatVigil uses only the standard Servlet API (`javax.servlet` / `jakarta.servlet`) and Java SE APIs. Tomcat internals are accessed via reflection — no Tomcat JARs on the classpath are needed.

---

## License

[MIT](LICENSE) — free to use, modify, and distribute.
