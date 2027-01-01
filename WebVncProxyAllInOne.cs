using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

class WebVncProxy
{
    private const int DefaultHttpPort = 443;
    private static string VncHost = "127.0.0.1";
    private static string CertificatePassword = "webvnc";
    private const int DefaultVncPort = 45919;

    // Password protecting both VNC and File Transfer endpoints
    private static string EmbeddedVncPassword;
    // WebVncProxyAllInOne.cfg lives next to the EXE. Order and descriptive headings do not matter.
    // Legacy command-line options remain supported as optional overrides.
    private sealed class ServerOptions
    {
        public string Password;
        public int HttpsPort = DefaultHttpPort;
        public int VncPort = DefaultVncPort;
        public bool EmbeddedVnc = true;
        public string TargetHost = "127.0.0.1";
        public string SharedFolder = "SharedFiles";
        public string CertificateFile = "WebVncCert.pfx";
        public string CertificatePassword = "webvnc";
        public int MaxFps = 60;
        public double ScrollSpeed = 0.75;
        public bool PerformanceDiagnostics = false;
        public bool PersistentDiagnostics = false;
    }

    private static bool ParseConfigBoolean(string value, string key)
    {
        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) || value == "1" ||
            string.Equals(value, "yes", StringComparison.OrdinalIgnoreCase)) return true;
        if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase) || value == "0" ||
            string.Equals(value, "no", StringComparison.OrdinalIgnoreCase)) return false;
        throw new IOException(key + " must be true or false.");
    }

    private static int ParseConfigPort(string value, string key)
    {
        int port;
        if (!int.TryParse(value, out port) || port < 1 || port > 65535)
            throw new IOException(key + " must be an integer from 1 to 65535.");
        return port;
    }

    private static string ExpandConfigPath(string value, string exeDir)
    {
        // %downloads% resolves to the current Windows user's real Known Folder.
        string downloads = GetWindowsDownloadsFolder();
        if (string.IsNullOrEmpty(downloads))
            downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        value = Regex.Replace(value, @"%downloads%", delegate(Match m) { return downloads; }, RegexOptions.IgnoreCase);
        value = Regex.Replace(value, @"%exedir%", delegate(Match m) { return exeDir; }, RegexOptions.IgnoreCase);
        value = Environment.ExpandEnvironmentVariables(value);
        if (!Path.IsPathRooted(value)) value = Path.Combine(exeDir, value);
        return Path.GetFullPath(value);
    }

    private static ServerOptions LoadConfig(string exeDir)
    {
        string path = Path.Combine(exeDir, "WebVncProxyAllInOne.cfg");
        if (!File.Exists(path)) throw new IOException("Missing configuration file: " + path);
        ServerOptions options = new ServerOptions();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int lineNumber = 0;
        foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
        {
            lineNumber++;
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#") || line.StartsWith(";")) continue;
            int eq = line.IndexOf('=');
            if (eq < 0) continue;  // Standalone section heading, e.g. "VNC server".
            if (eq == 0) throw new IOException("Missing key at line " + lineNumber + ".");
            string key = line.Substring(0, eq).Trim();
            string value = line.Substring(eq + 1).Trim();
            if (key.Length == 0) throw new IOException("Missing key at line " + lineNumber + ".");
            if (!seen.Add(key)) throw new IOException("Duplicate active configuration key '" + key + "' at line " + lineNumber + ".");
            switch (key.ToLowerInvariant())
            {
                case "password": options.Password = value; break;
                case "scrollspeed":
                    double speed;
                    if (!double.TryParse(value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out speed) || double.IsNaN(speed) || double.IsInfinity(speed) || speed < 0.1 || speed > 3.0)
                        throw new IOException("ScrollSpeed must be between 0.1 and 3.0.");
                    options.ScrollSpeed = speed;
                    break;
                case "maxfps":
                    int fps;
                    if (!int.TryParse(value, out fps) || fps < 1 || fps > 60)
                        throw new IOException("MaxFps must be between 1 and 60.");
                    options.MaxFps = fps;
                    break;
                case "performancediagnostics": options.PerformanceDiagnostics = ParseConfigBoolean(value, key); break;
                case "persistentdiagnostics": options.PersistentDiagnostics = ParseConfigBoolean(value, key); break;
                case "httpsport": options.HttpsPort = ParseConfigPort(value, key); break;
                case "vncport": options.VncPort = ParseConfigPort(value, key); break;
                case "vnchost":
                    if (string.IsNullOrWhiteSpace(value) || value.IndexOfAny(new[] { '/', '\\', ' ', '\t' }) >= 0 || value == "0.0.0.0" || value == "::")
                        throw new IOException("VncHost must name a reachable VNC server, e.g. 127.0.0.1.");
                    options.TargetHost = value;
                    break;
                case "vncmode":
                    if (string.Equals(value, "Embedded", StringComparison.OrdinalIgnoreCase)) options.EmbeddedVnc = true;
                    else if (string.Equals(value, "External", StringComparison.OrdinalIgnoreCase)) options.EmbeddedVnc = false;
                    else throw new IOException("VncMode must be Embedded or External.");
                    break;
                case "novnc": options.EmbeddedVnc = !ParseConfigBoolean(value, key); break;
                case "sharedfolder":
                    if (value.Length == 0) throw new IOException("SharedFolder cannot be empty.");
                    options.SharedFolder = value;
                    break;
                case "certificatefile":
                    if (value.Length == 0) throw new IOException("CertificateFile cannot be empty.");
                    options.CertificateFile = value;
                    break;
                case "certificatepassword":
                    if (value.Length == 0) throw new IOException("CertificatePassword cannot be empty.");
                    options.CertificatePassword = value;
                    break;
                default: throw new IOException("Unrecognized configuration key '" + key + "' on line " + lineNumber + ".");
            }
        }
        if (options.Password == null || options.Password.Length < 1 || options.Password.Length > 8)
            throw new IOException("Password in WebVncProxyAllInOne.cfg must be 1-8 characters (VNC authentication limit).");
        foreach (char c in options.Password) if (c < 32 || c > 126)
            throw new IOException("Password must contain printable ASCII characters only.");
        if (seen.Contains("VncMode") && seen.Contains("NoVnc"))
            throw new IOException("Specify only VncMode or NoVnc, not both.");
        // Absent VncPort follows selected mode. An explicit value is never silently replaced.
        if (!seen.Contains("VncPort") && !options.EmbeddedVnc) options.VncPort = 5900;
        if (options.EmbeddedVnc && !string.Equals(options.TargetHost, "127.0.0.1", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(options.TargetHost, "localhost", StringComparison.OrdinalIgnoreCase) && options.TargetHost != "::1")
            throw new IOException("Embedded VNC runs locally. Set VncHost=127.0.0.1 or use VncMode=External.");
        options.SharedFolder = ExpandConfigPath(options.SharedFolder, exeDir);
        options.CertificateFile = ExpandConfigPath(options.CertificateFile, exeDir);
        return options;
    }

    private static string SharedDirPath;
    private static string CertPfxPath;
    private static X509Certificate2 ServerCert;
    private static int ActiveHttpPort;
    private static int ActiveVncPort;
    private static bool StartEmbeddedVnc;
    private static int ConfiguredMaxFps = 60;
    private static double ConfiguredScrollSpeed = 0.75;
    private static readonly SemaphoreSlim ClientSlots = new SemaphoreSlim(32, 32);
    private static bool PerfDiagnostics;
    private static TrayAppContext TrayContext;
	

    private static readonly Guid FolderIdDownloads = new Guid("374DE290-123F-4565-9164-39C4925E467B");

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHGetKnownFolderPath(
        [MarshalAs(UnmanagedType.LPStruct)] Guid rfid,
        uint dwFlags,
        IntPtr hToken,
        out IntPtr ppszPath);

    private static string GetWindowsDownloadsFolder()
    {
        try
        {
            IntPtr outPath;
            int hr = SHGetKnownFolderPath(FolderIdDownloads, 0, IntPtr.Zero, out outPath);
            if (hr == 0 && outPath != IntPtr.Zero)
            {
                try { return Marshal.PtrToStringUni(outPath); }
                finally { Marshal.FreeCoTaskMem(outPath); }
            }
        }
        catch { }
        return null;
    }

    private struct AuthFailInfo
    {
        public int FailCount;
        public long LastFailTick;
    }

    private static readonly object AuthLock = new object();
    private static readonly Dictionary<string, AuthFailInfo> AuthFailures = new Dictionary<string, AuthFailInfo>();

    private static string GetClientIpKey(EndPoint ep)
    {
        IPEndPoint ipe = ep as IPEndPoint;
        if (ipe != null && ipe.Address != null)
        {
            if (ipe.Address.IsIPv4MappedToIPv6) return ipe.Address.MapToIPv4().ToString();
            return ipe.Address.ToString();
        }
        return "unknown";
    }

    private static void EnforceAuthDelay(string ipKey)
    {
        int delayMs = 0;
        lock (AuthLock)
        {
            AuthFailInfo info;
            if (AuthFailures.TryGetValue(ipKey, out info) && info.FailCount > 0)
            {
                long elapsed = unchecked(Environment.TickCount - info.LastFailTick);
                if (elapsed > 600000L)
                {
                    AuthFailures.Remove(ipKey);
                }
                else
                {
                    int exp = Math.Min(info.FailCount - 1, 10);
                    delayMs = 250 * (1 << exp);
                    if (delayMs > 30000) delayMs = 30000;
                }
            }
        }
        if (delayMs > 0)
        {
            Thread.Sleep(delayMs);
        }
    }

    private static void RecordAuthFailure(string ipKey)
    {
        int count;
        lock (AuthLock)
        {
            AuthFailInfo info;
            AuthFailures.TryGetValue(ipKey, out info);
            info.FailCount++;
            info.LastFailTick = Environment.TickCount;
            AuthFailures[ipKey] = info;
            count = info.FailCount;
        }
        if (count == 1 || count % 3 == 0)
        {
            Log("Brute-force guard: failed auth #" + count + " from " + ipKey);
        }
    }

    private static void ClearAuthFailures(string ipKey)
    {
        lock (AuthLock)
        {
            AuthFailures.Remove(ipKey);
        }
    }

    [STAThread]
    static void Main(string[] args)
    {
        OriginalStartupArguments = (string[])args.Clone();
        try { SetProcessDPIAware(); } catch { }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        ServerOptions settings;
        try { settings = LoadConfig(exeDir); }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message + "\n\nCheck WebVncProxyAllInOne.cfg beside the EXE.",
                "WebVNC configuration error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        // CFG is authoritative unless an old launch option explicitly overrides it.
        int httpPort = settings.HttpsPort;
        int vncPort = settings.VncPort;
        bool startEmbedded = settings.EmbeddedVnc;
        string sharedFolder = settings.SharedFolder;
        int posArg = 0;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (string.Equals(a, "--no-vnc", StringComparison.OrdinalIgnoreCase)) startEmbedded = false;
            else if (string.Equals(a, "--downloads", StringComparison.OrdinalIgnoreCase))
                sharedFolder = ExpandConfigPath("%downloads%", exeDir);
            else if (string.Equals(a, "--shared-dir", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 == args.Length) { MessageBox.Show("Missing value after --shared-dir"); return; }
                sharedFolder = ExpandConfigPath(args[++i].Trim('"'), exeDir);
            }
            else if (a.StartsWith("--shared-dir=", StringComparison.OrdinalIgnoreCase))
                sharedFolder = ExpandConfigPath(a.Substring("--shared-dir=".Length).Trim('"'), exeDir);
            else
            {
                int parsed;
                if (!int.TryParse(a, out parsed) || parsed < 1 || parsed > 65535 || posArg >= 2)
                {
                    MessageBox.Show("Unrecognized or invalid command-line argument: " + a, "WebVNC configuration error");
                    return;
                }
                if (posArg == 0) httpPort = parsed;
                else vncPort = parsed;
                posArg++;
            }
        }
        // --no-vnc only changes mode; supply 5900 via VncPort or legacy second argument.
        if (startEmbedded && settings.TargetHost != "127.0.0.1" && settings.TargetHost != "localhost" && settings.TargetHost != "::1")
        {
            MessageBox.Show("Embedded VNC requires local VncHost.", "WebVNC configuration error");
            return;
        }
        EmbeddedVncPassword = settings.Password;
        ConfiguredMaxFps = settings.MaxFps;
        ConfiguredScrollSpeed = settings.ScrollSpeed;
        PerfDiagnostics = settings.PerformanceDiagnostics;
        CertificatePassword = settings.CertificatePassword;
        VncHost = settings.TargetHost;
        ActiveHttpPort = httpPort;
        ActiveVncPort = vncPort;
        StartEmbeddedVnc = startEmbedded;
        SharedDirPath = sharedFolder;
        CertPfxPath = settings.CertificateFile;
        try { Directory.CreateDirectory(SharedDirPath); }
        catch (Exception ex)
        {
            MessageBox.Show("Cannot access SharedFolder '" + SharedDirPath + "':\n" + ex.Message,
                "WebVNC configuration error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        if (settings.PersistentDiagnostics) StartDiskLog();
        TrayContext = new TrayAppContext();

        ServerCert = LoadOrCreateSelfSignedCert(CertPfxPath, GetLanIpString());
        if (ServerCert == null)
        {
            MessageBox.Show(
                "Failed to load or generate TLS certificate at:\n" + CertPfxPath,
                "WebVNC Proxy",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return;
        }

        if (startEmbedded)
        {
            EmbeddedVncServer vncServer = new EmbeddedVncServer(IPAddress.Loopback, vncPort, EmbeddedVncPassword);
            Thread srvThread = new Thread(vncServer.Run);
            srvThread.IsBackground = true;
            srvThread.Start();
        }

        TcpListener listener = new TcpListener(IPAddress.Any, httpPort);
        try
        {
            listener.Start();
        }
        catch (SocketException ex)
        {
            MessageBox.Show(
                "Failed to bind HTTPS port " + httpPort + ":\n" + ex.Message +
                "\n\nChoose an available HttpsPort in WebVncProxyAllInOne.cfg or check permissions.",
                "WebVNC Proxy",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return;
        }

        bool isAdmin = IsRunningAsAdmin();
        Log("All-in-One HTTPS HTML5 VNC Server & Proxy started.");
        Log("  HTTPS URL   : " + GetLanUrl());
        Log("  VNC Target  : " + VncHost + ":" + vncPort + (startEmbedded ? " (embedded)" : " (external --no-vnc)"));
        Log("  Config File : " + Path.Combine(exeDir, "WebVncProxyAllInOne.cfg"));
        Log("  SharedFiles : " + SharedDirPath);
        Log("  Cert File   : " + CertPfxPath);
        Log("  Scroll speed: " + ConfiguredScrollSpeed.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture));
        Log("  Max FPS     : " + ConfiguredMaxFps + " (embedded capture; browser refresh remains display-limited)");
        Log("  Performance : " + (PerfDiagnostics ? "logging every 10s per embedded client" : "logging off"));
        Log("  Persistent diagnostics: " + (settings.PersistentDiagnostics ? "on" : "off"));
        Log("  Elevated    : " + (isAdmin ? "Yes (Task Manager & admin windows supported)" : "No (use 'Restart as Administrator' in tray for Task Manager)"));

        Thread acceptThread = new Thread(delegate()
        {
            while (true)
            {
                try
                {
                    TcpClient client = listener.AcceptTcpClient();
                    ConfigureSocket(client);
                    if (!ClientSlots.Wait(0)) { client.Close(); continue; }
                    Thread t = new Thread(delegate() {
                        try { HandleClient(client, vncPort); }
                        catch (Exception ex) {
                            if (ex is ObjectDisposedException || ex is IOException || ex is SocketException)
                                Log("Client connection ended: " + ex.Message);
                            else Log("Client handler error: " + ex.ToString());
                            try { client.Close(); } catch { }
                        }
                        finally { ClientSlots.Release(); }
                    });
                    t.IsBackground = true;
                    t.Start();
                }
                catch (Exception ex)
                {
                    Log("Accept error: " + ex.Message);
                }
            }
        });
        acceptThread.IsBackground = true;
        acceptThread.Start();

        StartUpdateWatcher();
        Application.Run(TrayContext);
    }

    private static string[] OriginalStartupArguments = new string[0];
    private static int UpdateStarted;
    private static long LastUpdateSize = -1;
    private static DateTime LastUpdateWriteUtc = DateTime.MinValue;
    private static string QuoteWindowsArgument(string arg)
    {
        StringBuilder sb = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { sb.Append('\\', slashes * 2 + 1); sb.Append('"'); slashes = 0; continue; }
            sb.Append('\\', slashes); slashes = 0; sb.Append(c);
        }
        sb.Append('\\', slashes * 2); sb.Append('"');
        return sb.ToString();
    }
    private static void StartUpdateWatcher()
    {
        Thread t = new Thread(delegate()
        {
            while (true)
            {
                Thread.Sleep(3000);
                try { CheckForStagedUpdate(); }
                catch (Exception ex) { Log("Update check: " + ex.Message); }
            }
        });
        t.IsBackground = true;
        t.Start();
    }
    private static void CheckForStagedUpdate()
    {
        if (Interlocked.CompareExchange(ref UpdateStarted, 0, 0) != 0) return;
        string exe = Application.ExecutablePath;
        string dir = Path.GetDirectoryName(exe);
        string staged = Path.Combine(dir, "WebVncProxyAllInOne.new");
        if (!File.Exists(staged)) { LastUpdateSize = -1; return; }
        FileInfo fi = new FileInfo(staged);
        if (fi.Length < 4096 || fi.Length != LastUpdateSize ||
            fi.LastWriteTimeUtc != LastUpdateWriteUtc ||
            (DateTime.UtcNow - fi.LastWriteTimeUtc).TotalSeconds < 3)
        {
            LastUpdateSize = fi.Length;
            LastUpdateWriteUtc = fi.LastWriteTimeUtc;
            return;
        }
        try { AssemblyName.GetAssemblyName(staged); }
        catch (Exception ex) { Log("Update rejected: " + ex.Message); return; }
        if (Interlocked.CompareExchange(ref UpdateStarted, 1, 0) != 0) return;
        try
        {
            string helper = Path.Combine(dir, "WebVncUpdater.exe");
            if (!File.Exists(helper)) throw new FileNotFoundException("Updater missing", helper);
            List<string> quoted = new List<string>();
            foreach (string a in OriginalStartupArguments) quoted.Add(QuoteWindowsArgument(a));
            string cmdLine = string.Join(" ", quoted.ToArray());
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = helper;
            psi.Arguments = Process.GetCurrentProcess().Id + " " +
                QuoteWindowsArgument(Convert.ToBase64String(Encoding.Unicode.GetBytes(exe))) + " " +
                QuoteWindowsArgument(Convert.ToBase64String(Encoding.Unicode.GetBytes(cmdLine)));
            psi.WorkingDirectory = dir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            Process p = Process.Start(psi);
            if (p == null) throw new IOException("Updater could not start");
            Log("Staged update detected. Shutting down for standalone updater.");
            Environment.Exit(0);
        }
        catch (Exception ex)
        {
            Interlocked.Exchange(ref UpdateStarted, 0);
            Log("Update failed to start; keeping server: " + ex.Message);
        }
    }

    static X509Certificate2 LoadOrCreateSelfSignedCert(string pfxPath, string ipStr)
    {
        string certPass = CertificatePassword;
        try
        {
            if (!File.Exists(pfxPath))
            {
                string safeIp = ipStr.Replace("'", "");
                string psScript =
                    "$ip = '" + safeIp + "'; " +
                    "$cert = New-SelfSignedCertificate " +
                    "-Subject ('CN=' + $ip) " +
                    "-KeyAlgorithm RSA " +
                    "-KeyLength 2048 " +
                    "-KeyExportPolicy Exportable " +
                    "-KeyUsage DigitalSignature, KeyEncipherment " +
                    "-TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1', ('2.5.29.17={text}IPAddress=' + $ip + '&DNS=localhost')) " +
                    "-CertStoreLocation 'Cert:\\CurrentUser\\My' " +
                    "-NotAfter (Get-Date).AddYears(5); " +
                    "$pwd = ConvertTo-SecureString '" + certPass.Replace("'", "''") + "' -AsPlainText -Force; " +
                    "Export-PfxCertificate -Cert $cert -FilePath '" + pfxPath.Replace("'", "''") + "' -Password $pwd | Out-Null; " +
                    "Remove-Item -Path ('Cert:\\CurrentUser\\My\\' + $cert.Thumbprint) -Force";

                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = "powershell.exe";
                psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command \"" + psScript + "\"";
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(15000);
                }
            }

            if (File.Exists(pfxPath))
            {
                return new X509Certificate2(
                    pfxPath,
                    certPass,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet);
            }
        }
        catch (Exception ex)
        {
            Log("Certificate error: " + ex.Message);
        }
        return null;
    }

    static bool IsRunningAsAdmin()
    {
        try
        {
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            WindowsPrincipal p = new WindowsPrincipal(id);
            return p.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    // Bounded, asynchronous persistent diagnostics: never write to disk on the UI thread.
    private static readonly object DiskLogLock = new object();
    private static readonly Queue<string> DiskLogQueue = new Queue<string>();
    private static readonly AutoResetEvent DiskLogWake = new AutoResetEvent(false);
    private static int DiskLogStarted;
    private static string DiskLogPath;
    private static void StartDiskLog()
    {
        if (Interlocked.Exchange(ref DiskLogStarted, 1) != 0) return;
        DiskLogPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "WebVncDiagnostics.log");
        Thread writer = new Thread(delegate()
        {
            while (true)
            {
                DiskLogWake.WaitOne(1000);
                List<string> batch = new List<string>();
                lock (DiskLogLock)
                {
                    while (DiskLogQueue.Count > 0 && batch.Count < 500) batch.Add(DiskLogQueue.Dequeue());
                }
                if (batch.Count == 0) continue;
                try
                {
                    if (File.Exists(DiskLogPath) && new FileInfo(DiskLogPath).Length > 2097152)
                    {
                        string old = DiskLogPath + ".1";
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(DiskLogPath, old);
                    }
                    File.AppendAllLines(DiskLogPath, batch.ToArray(), Encoding.UTF8);
                }
                catch { /* Logging must never take down the remote-access server. */ }
            }
        });
        writer.IsBackground = true;
        writer.Start();
    }
    private static string ProcessSummary()
    {
        try
        {
            using (Process p = Process.GetCurrentProcess())
                return "threads=" + p.Threads.Count + " workingSetMiB=" + (p.WorkingSet64 / 1048576) +
                    " privateMiB=" + (p.PrivateMemorySize64 / 1048576) +
                    " managedMiB=" + (GC.GetTotalMemory(false) / 1048576);
        }
        catch { return "process counters unavailable"; }
    }
    static void Log(string msg)
    {
        string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
        if (TrayContext != null) TrayContext.AppendLog(line);
        if (Interlocked.CompareExchange(ref DiskLogStarted, 0, 0) != 0)
        {
            lock (DiskLogLock)
            {
                if (DiskLogQueue.Count >= 2000) DiskLogQueue.Dequeue();
                DiskLogQueue.Enqueue(DateTime.Now.ToString("yyyy-MM-dd ") + line);
            }
            DiskLogWake.Set();
        }
    }

    static string GetLanIpString()
    {
        try
        {
            IPHostEntry host = Dns.GetHostEntry(Dns.GetHostName());
            for (int i = 0; i < host.AddressList.Length; i++)
            {
                IPAddress addr = host.AddressList[i];
                if (addr.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(addr))
                {
                    return addr.ToString();
                }
            }
        }
        catch { }
        return "127.0.0.1";
    }

    static string GetLanUrl()
    {
        string ip = GetLanIpString();
        return "https://" + ip + (ActiveHttpPort == 443 ? "/" : ":" + ActiveHttpPort + "/");
    }

    private static string BuildArgumentsString()
    {
        // Reload CFG on restart. Preserve only explicit command-line overrides.
        List<string> quoted = new List<string>();
        foreach (string a in OriginalStartupArguments) quoted.Add(QuoteWindowsArgument(a));
        return string.Join(" ", quoted.ToArray());
    }

    class TrayAppContext : ApplicationContext
    {
        private readonly NotifyIcon _trayIcon;
        private readonly Icon _appIcon;
        private readonly List<string> _logLines = new List<string>();
        private readonly object _logLock = new object();
        private Form _logForm;
        private TextBox _logBox;
        private System.Windows.Forms.Timer _logTimer;
        private int _logVersion, _displayedVersion;

        private int _lastUiTick = Environment.TickCount;
        private void StartUiWatchdog()
        {
            Thread monitor = new Thread(delegate()
            {
                bool warned = false;
                while (true)
                {
                    Thread.Sleep(2000);
                    int age = unchecked(Environment.TickCount - Interlocked.CompareExchange(ref _lastUiTick, 0, 0));
                    if (age > 10000 && !warned)
                    {
                        warned = true;
                        Log("UI WATCHDOG: message loop unresponsive for " + age + " ms; " + ProcessSummary());
                    }
                    else if (age < 2000 && warned)
                    {
                        warned = false;
                        Log("UI WATCHDOG: message loop recovered; " + ProcessSummary());
                    }
                }
            });
            monitor.IsBackground = true;
            monitor.Start();
        }
        public TrayAppContext()
        {
            Icon extracted = null;
            try { extracted = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            _appIcon = extracted ?? SystemIcons.Application;

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("Copy HTTPS URL (" + GetLanUrl() + ")", null, OnCopyUrl);
            menu.Items.Add("Open SharedFiles Folder", null, OnOpenSharedFolder);
            menu.Items.Add("Show Status Log", null, OnShowLog);
            menu.Items.Add("Restart Server", null, OnRestartServer);
            if (!IsRunningAsAdmin())
            {
                menu.Items.Add("Restart as Administrator", null, OnRestartAsAdmin);
            }
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, OnExit);

            _trayIcon = new NotifyIcon();
            _trayIcon.Icon = _appIcon;
            _trayIcon.Text = "WebVNC HTTPS (" + GetLanUrl() + ")";
            _trayIcon.ContextMenuStrip = menu;
            _trayIcon.Visible = true;
            _trayIcon.DoubleClick += OnShowLog;
            _logTimer = new System.Windows.Forms.Timer();
            _logTimer.Interval = 500;
            _logTimer.Tick += delegate(object sender, EventArgs e) {
                Interlocked.Exchange(ref _lastUiTick, Environment.TickCount);
                RefreshLogView();
            };
            _logTimer.Start();
            StartUiWatchdog();
        }

        public void AppendLog(string line)
        {
            lock (_logLock) { _logLines.Add(line); if (_logLines.Count > 300) _logLines.RemoveAt(0); _logVersion++; }
        }
        private void RefreshLogView()
        {
            if (_logForm == null || _logForm.IsDisposed || !_logForm.Visible || _logBox == null || _logBox.IsDisposed) return;
            string text;
            lock (_logLock) { if (_displayedVersion == _logVersion) return; text = string.Join("\r\n", _logLines.ToArray()) + "\r\n"; _displayedVersion = _logVersion; }
            _logBox.Text = text;
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
        }
        private void OnCopyUrl(object sender, EventArgs e)
        {
            string url = GetLanUrl();
            try { Clipboard.SetText(url); } catch { }
            _trayIcon.ShowBalloonTip(2000, "WebVNC Proxy", "Copied: " + url, ToolTipIcon.Info);
        }

        private void OnOpenSharedFolder(object sender, EventArgs e)
        {
            try
            {
                Directory.CreateDirectory(SharedDirPath);
                Process.Start("explorer.exe", "\"" + SharedDirPath + "\"");
            }
            catch { }
        }

        private void OnRestartServer(object sender, EventArgs e)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.Arguments = BuildArgumentsString();
                psi.WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory;
                psi.UseShellExecute = true;
                Process.Start(psi);

                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                Environment.Exit(0);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to restart server:\n" + ex.Message, "WebVNC Proxy", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnRestartAsAdmin(object sender, EventArgs e)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.Arguments = BuildArgumentsString();
                psi.WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory;
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);

                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                Environment.Exit(0);
            }
            catch { }
        }

        private void OnShowLog(object sender, EventArgs e)
        {
            if (_logForm == null || _logForm.IsDisposed)
            {
                _logForm = new Form();
                _logForm.Text = "WebVNC Proxy - Status & Log";
                _logForm.Icon = _appIcon;
                _logForm.Size = new Size(640, 380);
                _logForm.StartPosition = FormStartPosition.CenterScreen;
                _logForm.ShowInTaskbar = false;

                _logBox = new TextBox();
                _logBox.Multiline = true;
                _logBox.ReadOnly = true;
                _logBox.ShortcutsEnabled = true;
                _logBox.KeyDown += delegate(object logSender, KeyEventArgs logArgs)
                {
                    if (logArgs.Control && logArgs.KeyCode == Keys.A)
                    {
                        _logBox.SelectAll();
                        logArgs.SuppressKeyPress = true;
                    }
                };
                _logBox.ScrollBars = ScrollBars.Vertical;
                _logBox.Dock = DockStyle.Fill;
                _logBox.Font = new Font("Consolas", 9.5f);
                _logBox.BackColor = Color.FromArgb(24, 24, 24);
                _logBox.ForeColor = Color.FromArgb(220, 220, 220);

                lock (_logLock)
                {
                    _logBox.Text = string.Join("\r\n", _logLines.ToArray()) + "\r\n";
                }

                _logForm.Controls.Add(_logBox);
                _logForm.FormClosing += delegate(object s, FormClosingEventArgs args)
                {
                    if (args.CloseReason == CloseReason.UserClosing)
                    {
                        args.Cancel = true;
                        _logForm.Hide();
                    }
                };
            }
            _logForm.Show();
            _displayedVersion = -1; RefreshLogView();
            _logForm.BringToFront();
        }

        private void OnExit(object sender, EventArgs e)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            Environment.Exit(0);
        }
    }

    static void ConfigureSocket(TcpClient c)
    {
        c.NoDelay = true;
        c.ReceiveBufferSize = 262144;
        c.SendBufferSize = 262144;
    }

    // Clipboard WebSocket frame codes (prefixed with 0xFE)
    // Format: [0xFE] [subType: 0x01=Text UTF-8, 0x02=Image PNG, 0x03=Request snapshot, 0x04=Toggle auto-push] [length: 4-byte big-endian] [payload]
    private const byte ClipMarker = 0xFE;
    private const byte ClipTypeText = 0x01;
    private const byte ClipTypeImagePng = 0x02;
    // Keep a bounded transfer size. 50 MP images should use compressed JPEG transport
    // rather than allocating multiple 32 MiB PNG/WebSocket copies on .NET 4.0.
    private const int MaxClipboardImageBytes = 33554432; // 32 MiB PNG safety ceiling
    private const byte ClipReqSnapshot = 0x03;

    private static readonly object ClipStateLock = new object();
    private static readonly SemaphoreSlim ClipboardReaders = new SemaphoreSlim(1, 1);
    // A timed-out STA worker still owns the semaphore until it actually exits.
    // Never force-release it: doing so would permit overlapping clipboard access.
    private static int ClipboardReadTimedOut = 0;
    private static int ClipboardBusyLastLogTick = 0;
    private static string LastHostClipHash = "";

    static string ComputeHash(byte[] data)
    {
        if (data == null || data.Length == 0) return "";
        using (SHA256 sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(data);
            return Convert.ToBase64String(h);
        }
    }

    static void SetHostClipboardText(string text)
    {
        if (string.IsNullOrEmpty(text)) return;
        byte[] raw = Encoding.UTF8.GetBytes(text);
        lock (ClipStateLock) { LastHostClipHash = "T:" + ComputeHash(raw); }

        Exception err = null;
        Thread t = new Thread(delegate()
        {
            try { Clipboard.SetText(text); }
            catch (Exception ex) { err = ex; }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join(2000);
        if (err != null) Log("Clipboard text set warning: " + err.Message);
    }

    // Called on a dedicated STA worker, never on the WebSocket receive thread.
    static string SetHostClipboardImagePng(byte[] pngBytes)
    {
        if (pngBytes == null || pngBytes.Length < 8 || pngBytes.Length > MaxClipboardImageBytes)
            return "Invalid PNG size (maximum 32 MiB)";
        try
        {
            using (MemoryStream ms = new MemoryStream(pngBytes, false))
            using (Image decoded = Image.FromStream(ms, true, true))
            {
                if (decoded.Width < 1 || decoded.Height < 1 ||
                    (long)decoded.Width * decoded.Height > 50000000L)
                    return "Image dimensions exceed safety limit";
                using (Bitmap bmp = new Bitmap(decoded.Width, decoded.Height, PixelFormat.Format32bppArgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(Color.White);
                        g.DrawImage(decoded, 0, 0, decoded.Width, decoded.Height);
                    }
                    Exception last = null;
                    for (int attempt = 0; attempt < 15; attempt++)
                    {
                        try
                        {
                            // SetDataObject(copy:true) lets Windows retain its own clipboard data.
                            Clipboard.SetDataObject(bmp, true, 3, 100);
                            lock (ClipStateLock) { LastHostClipHash = "I:" + ComputeHash(pngBytes); }
                            Log("Clipboard image set OK (" + pngBytes.Length + " bytes, " +
                                decoded.Width + "x" + decoded.Height + ").");
                            return null;
                        }
                        catch (ExternalException ex) { last = ex; Thread.Sleep(100); }
                    }
                    return "Windows clipboard busy: " + (last == null ? "unknown" : last.Message);
                }
            }
        }
        catch (Exception ex)
        {
            Log("Clipboard image set error: " + ex.ToString());
            return "Image decode/clipboard error: " + ex.Message;
        }
    }

    static void SendClipboardAck(Stream stream, object writeLock, bool ok, string message)
    {
        byte[] text = Encoding.UTF8.GetBytes((ok ? "OK:" : "ERROR:") + message);
        byte[] pkt = WrapClipboardWsFrame(0x05, text);
        using (TimedWriteLock.Enter(writeLock)) { try { SendWebSocketFrame(stream, 0x2, pkt, pkt.Length); } catch { } }
    }

    static byte[] TryExtractPngFromDataObject(IDataObject dobj)
    {
        if (dobj == null) return null;

        try
        {
            if (dobj.GetDataPresent(DataFormats.Bitmap))
            {
                object rawObj = dobj.GetData(DataFormats.Bitmap);
                Image img = rawObj as Image;
                if (img != null)
                {
                    using (img)
                    using (MemoryStream ms = new MemoryStream())
                    {
                        img.Save(ms, ImageFormat.Png);
                        if (ms.Length > 0 && ms.Length <= MaxClipboardImageBytes) return ms.ToArray();
                    }
                }
            }
        }
        catch { }

        string[] pngNames = new[] { "PNG", "image/png" };
        for (int i = 0; i < pngNames.Length; i++)
        {
            try
            {
                if (dobj.GetDataPresent(pngNames[i]))
                {
                    object o = dobj.GetData(pngNames[i]);
                    if (o is MemoryStream)
                    {
                        byte[] arr = ((MemoryStream)o).ToArray();
                        if (arr.Length > 8 && arr.Length <= MaxClipboardImageBytes) return arr;
                    }
                    else if (o is byte[])
                    {
                        byte[] arr = (byte[])o;
                        if (arr.Length > 8 && arr.Length <= MaxClipboardImageBytes) return arr;
                    }
                }
            }
            catch { }
        }

        return null;
    }

    // textOnly=true: automatic text polling; false: manual text/image snapshot.
    // Each browser watcher performs its own change detection.
    static bool TryBuildHostClipboardPacket(bool onlyIfChanged, bool textOnly, out byte clipSubType, out byte[] payloadBytes)
    {
        clipSubType = 0;
        payloadBytes = null;

        byte[] foundBytes = null;
        byte foundType = 0;

        string failure = null;
        if (!ClipboardReaders.Wait(0))
        {
            if (!onlyIfChanged)
            {
                int now = Environment.TickCount;
                int last = Interlocked.CompareExchange(ref ClipboardBusyLastLogTick, 0, 0);
                if (unchecked((uint)(now - last)) >= 30000U &&
                    Interlocked.CompareExchange(ref ClipboardBusyLastLogTick, now, last) == last)
                    Log("Clipboard read busy" + (Interlocked.CompareExchange(ref ClipboardReadTimedOut, 0, 0) != 0
                        ? " (previous STA read exceeded 5 s; waiting for worker to finish)" : "") + "; subsequent reads skipped");
            }
            return false;
        }
        Thread t = new Thread(delegate()
        {
            try
            {
                if (!textOnly && Clipboard.ContainsImage())
                {
                    using (Image img = Clipboard.GetImage())
                    {
                        if (img != null)
                        {
                            if ((long)img.Width * img.Height > 50000000L)
                            {
                                failure = "Clipboard image exceeds 50 megapixels";
                                return;
                            }
                            using (MemoryStream ms = new MemoryStream())
                            {
                                img.Save(ms, ImageFormat.Png);
                                if (ms.Length > 0 && ms.Length <= MaxClipboardImageBytes)
                                {
                                    foundBytes = ms.ToArray();
                                    foundType = ClipTypeImagePng;
                                    return;
                                }
                            }
                        }
                    }
                }

                if (!textOnly)
                {
                    IDataObject dobj = Clipboard.GetDataObject();
                    byte[] fallbackPng = TryExtractPngFromDataObject(dobj);
                    if (fallbackPng != null && fallbackPng.Length > 0)
                    {
                        foundBytes = fallbackPng;
                        foundType = ClipTypeImagePng;
                        return;
                    }
                }

                if (Clipboard.ContainsText())
                {
                    string txt = Clipboard.GetText();
                    if (!string.IsNullOrEmpty(txt))
                    {
                        byte[] raw = Encoding.UTF8.GetBytes(txt);
                        if (raw.Length <= 16777216)
                        {
                            foundBytes = raw;
                            foundType = ClipTypeText;
                        }
                    }
                }
            }
            catch (Exception ex) { failure = ex.GetType().Name + ": " + ex.Message; }
            finally
            {
                if (Interlocked.Exchange(ref ClipboardReadTimedOut, 0) != 0)
                    Log("Clipboard STA worker recovered after timeout");
                ClipboardReaders.Release();
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        try { t.Start(); }
        catch { ClipboardReaders.Release(); throw; }
        bool finished = t.Join(5000);
        if (!finished)
        {
            failure = "Clipboard STA read timed out after 5 seconds";
            // Worker may be blocked in Windows clipboard COM/GDI code. It must
            // release the semaphore itself when it exits, not from this thread.
            if (Interlocked.Exchange(ref ClipboardReadTimedOut, 1) == 0)
                Log("Clipboard STA read exceeded 5 s; disabling overlapping reads until it completes");
        }
        if (foundBytes == null || foundType == 0)
        {
            if (!onlyIfChanged)
                Log("Clipboard snapshot failed: " + (failure ?? "no supported text or image (or PNG exceeds 32 MiB) in clipboard") +
                    "; session=" + Process.GetCurrentProcess().SessionId +
                    "; user=" + Environment.UserName);
            return false;
        }

        string sig = (foundType == ClipTypeImagePng ? "I:" : "T:") + ComputeHash(foundBytes);
        lock (ClipStateLock)
        {
            // Auto-sync is deduplicated per browser by lastAutoHostSignature.
            // The global hash can already match after browser-to-host clipboard
            // writes or another viewer's poll; it must not suppress host-to-client sync.
            LastHostClipHash = sig;
        }

        clipSubType = foundType;
        payloadBytes = foundBytes;
        return true;
    }

    static byte[] WrapClipboardWsFrame(byte clipType, byte[] payload)
    {
        int len = payload.Length;
        byte[] frame = new byte[6 + len];
        frame[0] = ClipMarker;
        frame[1] = clipType;
        frame[2] = (byte)((len >> 24) & 0xFF);
        frame[3] = (byte)((len >> 16) & 0xFF);
        frame[4] = (byte)((len >> 8) & 0xFF);
        frame[5] = (byte)(len & 0xFF);
        if (len > 0) Buffer.BlockCopy(payload, 0, frame, 6, len);
        return frame;
    }

    static void HandleClient(TcpClient client, int vncPort)
    {
        string ipKey = GetClientIpKey(client.Client.RemoteEndPoint);
        using (client)
        {
            client.ReceiveTimeout = 8000;
            client.SendTimeout = 8000;
            SslStream sslStream = new SslStream(client.GetStream(), false);
            try
            {
                sslStream.AuthenticateAsServer(ServerCert, false, SslProtocols.Tls12, false);
            }
            catch (Exception ex)
            {
                // Known Schannel certificate-processing failure on some browser attempts.
                // Keep unexpected TLS failures visible; suppress only this exact known signature.
                bool knownCertFailure = ex is AuthenticationException &&
                    ex.InnerException is System.ComponentModel.Win32Exception &&
                    string.Equals(ex.InnerException.Message,
                        "An unknown error occurred while processing the certificate",
                        StringComparison.Ordinal);
                if (!knownCertFailure)
                    Log("TLS handshake failed from " + ipKey + ": " + ex.Message +
                        (ex.InnerException == null ? "" : "; inner=" + ex.InnerException.Message));
                return;
            }
            Stream stream = sslStream;
            string headerText = ReadHttpHeaders(stream);
            client.ReceiveTimeout = 0; // Long-lived WebSocket reads are governed by heartbeat.
            client.SendTimeout = 15000;
            sslStream.WriteTimeout = 15000; // Also bound writes at the TLS stream layer.
            if (string.IsNullOrEmpty(headerText)) return;

            string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length == 0) return;

            string[] reqParts = lines[0].Split(' ');
            if (reqParts.Length < 2) return;

            string method = reqParts[0].ToUpperInvariant();
            string rawUrl = reqParts[1];
            string path = rawUrl;
            string query = "";
            int qIdx = rawUrl.IndexOf('?');
            if (qIdx >= 0)
            {
                path = rawUrl.Substring(0, qIdx);
                query = rawUrl.Substring(qIdx + 1);
            }

            if (Regex.IsMatch(headerText, @"^Upgrade:\s*websocket\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase))
            {
                EnforceAuthDelay(ipKey);

                Match keyMatch = Regex.Match(headerText, @"^Sec-WebSocket-Key:\s*(.+?)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
                if (!keyMatch.Success) return;

                string wsKey = keyMatch.Groups[1].Value.Trim();
                string acceptKey = ComputeWebSocketAcceptKey(wsKey);

                string handshake =
                    "HTTP/1.1 101 Switching Protocols\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";

                byte[] handshakeBytes = Encoding.ASCII.GetBytes(handshake);
                stream.Write(handshakeBytes, 0, handshakeBytes.Length);
                stream.Flush();

                BridgeWebSocketToVnc(stream, vncPort, ipKey);
                return;
            }

            if (path == "/video/launch" && method == "GET")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                SendHttpText(stream, 200, CreateVideoTicket(ipKey));
            }
            else if (path == "/video/player" && method == "GET")
            {
                string session = RedeemVideoTicket(GetQueryParam(query, "ticket"), ipKey);
                if (session == null) { SendHttpText(stream, 401, "Invalid or expired video ticket"); return; }
                SendVideoPage(stream, session);
            }
            else if (path == "/video/list" && method == "GET")
            {
                if (!CheckVideoSession(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleManagerList(stream, GetQueryParam(query, "path"));
            }
            else if (path == "/video/stream" && method == "GET")
            {
                if (!CheckVideoSession(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleVideoStream(stream, headerText, GetQueryParam(query, "path"));
            }
            else if (path == "/files/list" && method == "GET")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleFileList(stream);
            }
            else if (path == "/files/download" && method == "GET")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                string fileName = GetQueryParam(query, "name");
                HandleFileDownload(stream, fileName);
            }
            else if (path == "/manager/list" && method == "GET")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleManagerList(stream, GetQueryParam(query, "path"));
            }
            else if (path == "/manager/download" && method == "GET")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleManagerDownload(stream, GetQueryParam(query, "path"));
            }
            else if (path == "/manager/upload" && method == "POST")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleManagerUpload(stream, headerText, query);
            }
            else if (path == "/files/upload" && method == "POST")
            {
                if (!CheckHttpAuth(headerText, ipKey)) { SendHttpText(stream, 401, "Unauthorized"); return; }
                HandleFileUpload(stream, headerText, query);
            }
            else
            {
                byte[] htmlBytes = Encoding.UTF8.GetBytes(GetHtmlPage());
                string httpResponse =
                    "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: text/html; charset=utf-8\r\n" +
                    "Content-Length: " + htmlBytes.Length + "\r\n" +
                    "Cache-Control: no-store\r\n" +
                    "Connection: close\r\n\r\n";

                byte[] headerBytes = Encoding.ASCII.GetBytes(httpResponse);
                stream.Write(headerBytes, 0, headerBytes.Length);
                stream.Write(htmlBytes, 0, htmlBytes.Length);
                stream.Flush();
            }
        }
    }

    // The launch ticket is single-use and expires in 60 seconds. The resulting
    // HttpOnly cookie is bound to the client IP and expires after 8 hours.
    private sealed class VideoAuthEntry
    {
        public string Ip;
        public DateTime Expires;
    }
    private static readonly object VideoAuthLock = new object();
    private static readonly Dictionary<string, VideoAuthEntry> VideoTickets = new Dictionary<string, VideoAuthEntry>();
    private static readonly Dictionary<string, VideoAuthEntry> VideoSessions = new Dictionary<string, VideoAuthEntry>();
    private static string RandomVideoToken()
    {
        byte[] bytes = new byte[32];
        using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
    private static void CleanVideoAuth()
    {
        DateTime now = DateTime.UtcNow;
        List<string> old = new List<string>();
        foreach (KeyValuePair<string, VideoAuthEntry> p in VideoTickets)
            if (p.Value.Expires <= now) old.Add(p.Key);
        foreach (string k in old) VideoTickets.Remove(k);
        old.Clear();
        foreach (KeyValuePair<string, VideoAuthEntry> p in VideoSessions)
            if (p.Value.Expires <= now) old.Add(p.Key);
        foreach (string k in old) VideoSessions.Remove(k);
    }
    private static string CreateVideoTicket(string ip)
    {
        lock (VideoAuthLock)
        {
            CleanVideoAuth();
            if (VideoTickets.Count >= 128 || VideoSessions.Count >= 128)
                throw new IOException("Too many video sessions");
            string token = RandomVideoToken();
            VideoTickets[token] = new VideoAuthEntry { Ip = ip, Expires = DateTime.UtcNow.AddSeconds(60) };
            return token;
        }
    }
    private static string RedeemVideoTicket(string token, string ip)
    {
        if (string.IsNullOrEmpty(token)) return null;
        lock (VideoAuthLock)
        {
            CleanVideoAuth();
            VideoAuthEntry entry;
            if (!VideoTickets.TryGetValue(token, out entry) || entry.Ip != ip) return null;
            VideoTickets.Remove(token);
            string session = RandomVideoToken();
            VideoSessions[session] = new VideoAuthEntry { Ip = ip, Expires = DateTime.UtcNow.AddHours(8) };
            return session;
        }
    }
    private static bool CheckVideoSession(string headers, string ip)
    {
        Match cookie = Regex.Match(headers, @"^Cookie:\s*(.+?)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        if (!cookie.Success) return false;
        Match token = Regex.Match(cookie.Groups[1].Value, @"(?:^|;\s*)WebVncVideo=([A-Za-z0-9_-]{43})(?:;|$)");
        if (!token.Success) return false;
        lock (VideoAuthLock)
        {
            VideoAuthEntry entry;
            return VideoSessions.TryGetValue(token.Groups[1].Value, out entry) &&
                entry.Ip == ip && entry.Expires > DateTime.UtcNow;
        }
    }
    private static void SendVideoPage(Stream stream, string session)
    {
        byte[] body = Encoding.UTF8.GetBytes(GetVideoHtmlPage());
        string headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" +
            "Content-Length: " + body.Length + "\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n" +
            "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n" +
            "Set-Cookie: WebVncVideo=" + session + "; Path=/video; Max-Age=28800; Secure; HttpOnly; SameSite=Strict\r\n" +
            "Connection: close\r\n\r\n";
        byte[] hb = Encoding.ASCII.GetBytes(headers);
        stream.Write(hb, 0, hb.Length);
        stream.Write(body, 0, body.Length);
    }
    private static bool IsVideoFile(string path)
    {
        switch (Path.GetExtension(path).ToLowerInvariant())
        {
            case ".mp4": case ".m4v": case ".mov": case ".webm":
            case ".mkv": case ".avi": case ".ogv": return true;
            default: return false;
        }
    }
    private static string VideoMime(string path)
    {
        switch (Path.GetExtension(path).ToLowerInvariant())
        {
            case ".mp4": case ".m4v": return "video/mp4";
            case ".mov": return "video/quicktime";
            case ".webm": return "video/webm";
            case ".ogv": return "video/ogg";
            case ".mkv": return "video/x-matroska";
            case ".avi": return "video/x-msvideo";
            default: return "application/octet-stream";
        }
    }
    private static void SendVideoRangeError(Stream stream, long length)
    {
        string h = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */" + length +
            "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        byte[] b = Encoding.ASCII.GetBytes(h);
        stream.Write(b, 0, b.Length);
    }
    private static void HandleVideoStream(Stream stream, string headers, string raw)
    {
        try
        {
            string path = ManagerPath(raw, false);
            if (!IsVideoFile(path)) { SendHttpText(stream, 400, "Not a supported video file extension"); return; }
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                long size = fs.Length, start = 0, end = size - 1;
                Match range = Regex.Match(headers, @"^Range:\s*(.+?)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
                bool partial = range.Success;
                if (partial)
                {
                    Match r = Regex.Match(range.Groups[1].Value.Trim(), @"^bytes=(\d*)-(\d*)$");
                    long a, b;
                    if (!r.Success || (r.Groups[1].Length == 0 && r.Groups[2].Length == 0))
                    { SendVideoRangeError(stream, size); return; }
                    if (r.Groups[1].Length == 0)
                    {
                        if (!long.TryParse(r.Groups[2].Value, out b) || b <= 0)
                        { SendVideoRangeError(stream, size); return; }
                        start = Math.Max(0, size - b);
                    }
                    else
                    {
                        if (!long.TryParse(r.Groups[1].Value, out a))
                        { SendVideoRangeError(stream, size); return; }
                        start = a;
                        if (r.Groups[2].Length > 0)
                        {
                            if (!long.TryParse(r.Groups[2].Value, out b) || b < start)
                            { SendVideoRangeError(stream, size); return; }
                            end = Math.Min(end, b);
                        }
                    }
                }
                if (size == 0 || start >= size) { SendVideoRangeError(stream, size); return; }
                long remaining = end - start + 1;
                string h = (partial ? "HTTP/1.1 206 Partial Content\r\n" : "HTTP/1.1 200 OK\r\n") +
                    "Content-Type: " + VideoMime(path) + "\r\nAccept-Ranges: bytes\r\n" +
                    "Content-Length: " + remaining + "\r\n" +
                    (partial ? "Content-Range: bytes " + start + "-" + end + "/" + size + "\r\n" : "") +
                    "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
                byte[] hb = Encoding.ASCII.GetBytes(h);
                stream.Write(hb, 0, hb.Length);
                fs.Position = start;
                byte[] buffer = new byte[65536];
                while (remaining > 0)
                {
                    int n = fs.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
                    if (n <= 0) break;
                    stream.Write(buffer, 0, n);
                    remaining -= n;
                }
            }
        }
        catch (Exception ex)
        {
            // Browsers routinely cancel outstanding Range requests when seeking,
            // switching videos or abandoning thumbnail generation.
            SocketException socket = ex as SocketException;
            if (socket == null && ex is IOException) socket = ex.InnerException as SocketException;
            bool expectedClose = socket != null &&
                (socket.SocketErrorCode == SocketError.ConnectionReset ||
                 socket.SocketErrorCode == SocketError.ConnectionAborted ||
                 socket.SocketErrorCode == SocketError.Shutdown);
            if (!expectedClose)
            {
                Log("Video stream: " + ex.Message);
                try { SendHttpText(stream, 400, "Video stream failed"); } catch { }
            }
        }
    }
    private static string GetVideoHtmlPage()
    {
        return @"<!doctype html>
<html lang=""en""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><meta name=""referrer"" content=""no-referrer""><title>WebVNC Video Player</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#151515;color:#eee;font:14px system-ui,sans-serif}header{display:none}button,input{font:inherit}button{padding:7px 11px;background:#345d85;border:0;border-radius:4px;color:white;cursor:pointer}button:hover{background:#487eae}main{display:grid;grid-template-columns:minmax(240px,320px) minmax(0,1fr);height:100vh}aside{border-right:1px solid #444;padding:10px;display:flex;flex-direction:column;min-height:0}#path{overflow-wrap:anywhere;color:#9ac7ff;margin:12px 0}#items{flex:1;min-height:80px;overflow-y:auto}#items button{display:block;text-align:left;width:100%;margin:3px 0;background:#292929;overflow-wrap:anywhere}#items button:hover{background:#404040}.videoRow{display:flex!important;align-items:center;gap:9px}.videoRow img{width:112px;height:63px;object-fit:contain;background:#111;flex:none}.videoInfo{min-width:0}.videoMeta{font-size:11px;color:#bbb;margin-top:3px}.videoName{overflow-wrap:anywhere}#filter{width:100%;padding:7px;background:#292929;color:white;border:1px solid #666}section{padding:14px;min-width:0;display:flex;flex-direction:column;gap:10px}video{width:100%;max-height:calc(100vh - 165px);background:black}#status{color:#9ac7ff;overflow-wrap:anywhere}#title{font-weight:600;overflow-wrap:anywhere}@media(max-width:650px){main{display:flex;flex-direction:column;height:auto}aside{max-height:38vh;border-right:0;border-bottom:1px solid #444}video{max-height:50vh}}
</style></head><body>
<main><aside><div><button id=""drives"">Drives</button> <button id=""up"">Up</button> <button id=""refresh"">Refresh</button></div><div id=""path"">Host drives</div><input id=""filter"" type=""search"" placeholder=""Filter videos and folders""><div id=""items""></div><label style=""display:block;margin:8px 0 3px""><input id=""thumbToggle"" type=""checkbox"" checked> Thumbnails on/off</label><div id=""status"" role=""status"" style=""font-size:12px"">Ready</div></aside>
<section><div id=""title"">Choose a video from the host</div><video id=""player"" controls playsinline preload=""metadata""></video><div>Video is streamed in its original format. H.265, MKV and AVI playback depend on browser support.</div></section></main>
<script>
(function(){
'use strict';
const el=id=>document.getElementById(id), video=el('player');
 document.addEventListener('keydown',e=>{
   if(e.key.toLowerCase()!=='f'||e.ctrlKey||e.altKey||e.metaKey||
      e.target.closest('input,textarea,select,[contenteditable]'))return;
   e.preventDefault();
   if(document.fullscreenElement){document.exitFullscreen().catch(()=>{});}
   else if(video.requestFullscreen){video.requestFullscreen().catch(()=>{});}
 });
let current='',parent=null,entries=[],thumbGeneration=0,thumbQueue=[],thumbBusy=false,thumbSeen=new Set();
const thumbObserver=new IntersectionObserver(items=>{for(const item of items){if(item.isIntersecting){thumbObserver.unobserve(item.target);queueThumb(item.target);}}},{root:null,rootMargin:'80px'});
function status(s){el('status').textContent=s;}
function allowed(name){return /\.(mp4|m4v|mov|webm|mkv|avi|ogv)$/i.test(name);}
async function browse(path){status('Loading...');try{
 const r=await fetch('/video/list?path='+encodeURIComponent(path||''),{cache:'no-store'});
 if(!r.ok)throw Error('HTTP '+r.status+' '+await r.text());
 const d=await r.json();current=d.path||'';parent=d.parent;entries=d.items||[];
 el('path').textContent=current||'Host drives';render();status('Ready');
}catch(e){status('Browse failed: '+e.message);}}
function sizeText(n){if(!Number.isFinite(n)||n<0)return '?';const units=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<units.length-1){n/=1024;i++;}return n.toFixed(i===0?0:1)+' '+units[i];}
function render(){thumbGeneration++;thumbQueue=[];thumbSeen.clear();const list=el('items');list.textContent='';const term=el('filter').value.toLowerCase();
 for(const f of entries){if(!f.dir&&!allowed(f.name))continue;if(!f.name.toLowerCase().includes(term))continue;
 const b=document.createElement('button');b.type='button';b.className='videoRow';
 if(f.dir){b.textContent='[Folder] '+f.name;b.onclick=()=>browse(f.path);}
 else {const info=document.createElement('span');info.className='videoInfo';
 const name=document.createElement('span');name.className='videoName';name.textContent=f.name;
 const meta=document.createElement('div');meta.className='videoMeta';meta.textContent=sizeText(Number(f.size))+' | '+(f.mtime||'Unknown date');
 info.append(name,meta);b.appendChild(info);b.onclick=()=>play(f.path,f.name);
 if(el('thumbToggle').checked){b.dataset.videoPath=f.path;thumbObserver.observe(b);}}
 list.appendChild(b);}}
function queueThumb(row){if(!el('thumbToggle').checked||!row.isConnected)return;
 const path=row.dataset.videoPath;if(!path||thumbSeen.has(path))return;
 thumbSeen.add(path);thumbQueue.push({row,path,generation:thumbGeneration});pumpThumbs();}
async function pumpThumbs(){if(thumbBusy)return;thumbBusy=true;
 try{while(thumbQueue.length&&el('thumbToggle').checked){const job=thumbQueue.shift();
 if(job.generation!==thumbGeneration||!job.row.isConnected)continue;
 try{const data=await makeThumb(job.path,job.generation);
 if(data&&job.generation===thumbGeneration&&job.row.isConnected&&el('thumbToggle').checked){
 const img=document.createElement('img');img.src=data;img.alt='Video thumbnail';img.loading='lazy';job.row.insertBefore(img,job.row.firstChild);}}
 catch(e){} }}finally{thumbBusy=false;}}
function makeThumb(path,generation){return new Promise(resolve=>{
 const v=document.createElement('video');v.preload='metadata';v.muted=true;v.playsInline=true;
 let finished=false;const timer=setTimeout(()=>done(null),6000);
 function done(data){if(finished)return;finished=true;clearTimeout(timer);v.pause();v.removeAttribute('src');v.load();resolve(data);}
 function capture(){if(generation!==thumbGeneration)return done(null);
 try{if(!v.videoWidth||!v.videoHeight)return done(null);
 const c=document.createElement('canvas');c.width=112;c.height=63;
 const ctx=c.getContext('2d');ctx.fillStyle='#111';ctx.fillRect(0,0,112,63);
 const scale=Math.min(112/v.videoWidth,63/v.videoHeight),w=v.videoWidth*scale,h=v.videoHeight*scale;
 ctx.drawImage(v,(112-w)/2,(63-h)/2,w,h);done(c.toDataURL('image/jpeg',0.65));}catch(e){done(null);}}
 v.addEventListener('loadedmetadata',()=>{if(generation!==thumbGeneration)return done(null);
 const t=Number.isFinite(v.duration)&&v.duration>1?Math.min(2,v.duration/4):0;
 if(t>0){try{v.currentTime=t;}catch(e){done(null);}}else capture();});
 v.addEventListener('seeked',capture);v.addEventListener('error',()=>done(null));
 v.src='/video/stream?path='+encodeURIComponent(path);v.load();
 });}
 el('thumbToggle').addEventListener('change',()=>{render();status(el('thumbToggle').checked?'Thumbnails ON: browser will read video data; this may use bandwidth.':'Thumbnails OFF');});
function play(path,name){video.pause();video.removeAttribute('src');video.load();
 video.src='/video/stream?path='+encodeURIComponent(path);el('title').textContent=name;
 status('Loading '+name+'...');video.load();video.play().catch(()=>{status('Press Play. If playback fails, the browser may not support this format/codec.');});}
video.addEventListener('playing',()=>status('Playing'));
video.addEventListener('error',()=>status('Cannot play this file. Check browser codec/container support or session expiry.'));
el('filter').addEventListener('input',render);
el('drives').onclick=()=>browse('');el('up').onclick=()=>browse(parent||'');el('refresh').onclick=()=>browse(current);
// Remove the one-use ticket from browser history after the page loads.
try{history.replaceState(null,'','/video/player');}catch(e){}
browse('');
})();
</script></body></html>";
    }

    static bool CheckHttpAuth(string headerText, string ipKey)
    {
        if (string.IsNullOrEmpty(EmbeddedVncPassword)) return true;
        EnforceAuthDelay(ipKey);
        Match m = Regex.Match(headerText, @"^X-Vnc-Auth:\s*(.+?)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        bool ok = m.Success && string.Equals(m.Groups[1].Value.Trim(), EmbeddedVncPassword, StringComparison.Ordinal);
        if (!ok) RecordAuthFailure(ipKey);
        else ClearAuthFailures(ipKey);
        return ok;
    }

    static string GetQueryParam(string query, string key)
    {
        if (string.IsNullOrEmpty(query)) return null;
        string[] pairs = query.Split('&');
        for (int i = 0; i < pairs.Length; i++)
        {
            int eq = pairs[i].IndexOf('=');
            if (eq > 0)
            {
                string k = Uri.UnescapeDataString(pairs[i].Substring(0, eq).Replace('+', ' '));
                if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
                    return Uri.UnescapeDataString(pairs[i].Substring(eq + 1).Replace('+', ' '));
            }
        }
        return null;
    }

    static string SanitizeFileName(string rawName)
    {
        if (string.IsNullOrEmpty(rawName)) return null;
        string name = Path.GetFileName(rawName.Trim());
        if (string.IsNullOrEmpty(name) || name == "." || name == "..") return null;
        char[] invalid = Path.GetInvalidFileNameChars();
        for (int i = 0; i < invalid.Length; i++)
            name = name.Replace(invalid[i], '_');
        return name;
    }

    static string GetUniqueTargetPath(string dir, string safeFileName)
    {
        string target = Path.Combine(dir, safeFileName);
        if (!File.Exists(target)) return target;

        string stem = Path.GetFileNameWithoutExtension(safeFileName);
        string ext = Path.GetExtension(safeFileName);
        int counter = 1;
        while (true)
        {
            string candidate = Path.Combine(dir, stem + " (" + counter + ")" + ext);
            if (!File.Exists(candidate)) return candidate;
            counter++;
        }
    }

    // Separate authenticated file manager. Only local drive paths are accepted;
    // no UNC paths, device namespaces or reparse-point traversal.
    static string ManagerPath(string raw, bool directory)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 1024) throw new IOException("Invalid path");
        if (raw.StartsWith(@"\\") || raw.StartsWith(@"//") || raw.IndexOf(':', 2) >= 0)
            throw new IOException("Network and device paths are not supported");
        string full = Path.GetFullPath(raw);
        string root = Path.GetPathRoot(full);
        if (root == null || root.Length != 3 || root[1] != ':' || root[2] != '\\' ||
            !char.IsLetter(root[0]) || !full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Only local drive paths are supported");
        DriveInfo drive = new DriveInfo(root);
        if (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable)
            throw new IOException("Drive type not permitted");
        // Reject reparse points in each existing ancestor, including final path.
        string check = root;
        if ((File.GetAttributes(check) & FileAttributes.ReparsePoint) != 0) throw new IOException("Reparse point not permitted");
        string tail = full.Substring(root.Length);
        foreach (string part in tail.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
        {
            check = Path.Combine(check, part);
            if (File.Exists(check) || Directory.Exists(check))
                if ((File.GetAttributes(check) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Reparse point not permitted");
        }
        if (directory ? !Directory.Exists(full) : !File.Exists(full))
            throw new FileNotFoundException("Path not found");
        return full;
    }
    static void SendManagerJson(Stream stream, string json)
    {
        byte[] body = Encoding.UTF8.GetBytes(json);
        string header = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: " + body.Length +
            "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
        byte[] h = Encoding.ASCII.GetBytes(header);
        stream.Write(h, 0, h.Length); stream.Write(body, 0, body.Length);
    }
    static void HandleManagerList(Stream stream, string raw)
    {
        try
        {
            StringBuilder json = new StringBuilder();
            if (string.IsNullOrEmpty(raw))
            {
                json.Append("{\"path\":\"\",\"parent\":null,\"items\":[");
                bool first = true;
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if ((d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) || !d.IsReady) continue;
                    if (!first) json.Append(','); first = false;
                    json.Append("{\"name\":\"").Append(EscapeJson(d.Name)).Append("\",\"path\":\"")
                        .Append(EscapeJson(d.RootDirectory.FullName)).Append("\",\"dir\":true,\"size\":0,\"mtime\":\"\"}");
                }
                json.Append("]}");
            }
            else
            {
                string dir = ManagerPath(raw, true);
                string root = Path.GetPathRoot(dir);
                string parent = string.Equals(dir.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                    ? null : Path.GetDirectoryName(dir.TrimEnd('\\'));
                json.Append("{\"path\":\"").Append(EscapeJson(dir)).Append("\",\"parent\":");
                json.Append(parent == null ? "null" : "\"" + EscapeJson(parent) + "\"");
                json.Append(",\"items\":[");
                bool first = true;
                int count = 0;
                foreach (string entry in Directory.EnumerateFileSystemEntries(dir))
                {
                    if (++count > 2000) break;
                    try
                    {
                        FileAttributes attr = File.GetAttributes(entry);
                        if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                        bool isDir = (attr & FileAttributes.Directory) != 0;
                        FileSystemInfo info = isDir ? (FileSystemInfo)new DirectoryInfo(entry) : new FileInfo(entry);
                        if (!first) json.Append(','); first = false;
                        json.Append("{\"name\":\"").Append(EscapeJson(info.Name)).Append("\",\"path\":\"")
                            .Append(EscapeJson(entry)).Append("\",\"dir\":").Append(isDir ? "true" : "false")
                            .Append(",\"size\":").Append(isDir ? 0L : ((FileInfo)info).Length)
                            .Append(",\"mtime\":\"").Append(info.LastWriteTime.ToString("yyyy-MM-dd HH:mm")).Append("\"}");
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
                json.Append("]}");
            }
            SendManagerJson(stream, json.ToString());
        }
        catch (Exception ex) { SendHttpText(stream, 400, "Browse failed: " + ex.Message); }
    }
    static void HandleManagerDownload(Stream stream, string raw)
    {
        try
        {
            string path = ManagerPath(raw, false);
            FileInfo fi = new FileInfo(path);
            // Open before sending response, so permission errors remain HTTP errors.
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=UTF-8''" +
                    Uri.EscapeDataString(fi.Name) + "\r\nLast-Modified: " + fi.LastWriteTimeUtc.ToString("R", System.Globalization.CultureInfo.InvariantCulture) + "\r\nContent-Length: " + fs.Length + "\r\nConnection: close\r\n\r\n";
                byte[] hb = Encoding.ASCII.GetBytes(hdr); stream.Write(hb, 0, hb.Length);
                byte[] buffer = new byte[65536]; int n;
                while ((n = fs.Read(buffer, 0, buffer.Length)) > 0) stream.Write(buffer, 0, n);
            }
            Log("File manager downloaded: " + path);
        }
        catch (Exception ex) { Log("File manager download: " + ex.Message); try { SendHttpText(stream, 400, ex.Message); } catch { } }
    }
    // Browser File.lastModified is milliseconds since the Unix epoch.
    static void RestoreUploadModifiedTime(string path, string query)
    {
        string value = GetQueryParam(query, "mtime");
        long ms;
        if (string.IsNullOrEmpty(value) || !long.TryParse(value, out ms)) return;
        try
        {
            DateTime utc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms);
            File.SetLastWriteTimeUtc(path, utc);
        }
        catch (ArgumentOutOfRangeException) { }
        catch (IOException ex) { Log("Could not restore upload modification time: " + ex.Message); }
        catch (UnauthorizedAccessException ex) { Log("Could not restore upload modification time: " + ex.Message); }
    }
    static void HandleManagerUpload(Stream stream, string headers, string query)
    {
        try
        {
            string dir = ManagerPath(GetQueryParam(query, "path"), true);
            string name = SanitizeFileName(GetQueryParam(query, "name"));
            if (string.IsNullOrEmpty(name) || name == "." || name == "..") throw new IOException("Invalid filename");
            Match match = Regex.Match(headers, @"^Content-Length:\s*(\d+)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            long size;
            if (!match.Success || !long.TryParse(match.Groups[1].Value, out size) || size < 0 || size > 2147483648L)
                throw new IOException("Invalid upload size (max 2 GiB)");
            string target = GetUniqueTargetPath(dir, name);
            long remaining = size;
            try
            {
                using (FileStream fs = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] buf = new byte[65536];
                    while (remaining > 0)
                    {
                        int n = stream.Read(buf, 0, (int)Math.Min(buf.Length, remaining));
                        if (n <= 0) throw new IOException("Upload interrupted");
                        fs.Write(buf, 0, n); remaining -= n;
                    }
                }
            }
            catch { try { File.Delete(target); } catch { } throw; }
            RestoreUploadModifiedTime(target, query);
            Log("File manager uploaded: " + target);
            SendHttpText(stream, 200, Path.GetFileName(target));
        }
        catch (Exception ex) { Log("File manager upload: " + ex.Message); try { SendHttpText(stream, 400, ex.Message); } catch { } }
    }
    static void HandleFileList(Stream stream)
    {
        Directory.CreateDirectory(SharedDirPath);
        DirectoryInfo di = new DirectoryInfo(SharedDirPath);
        FileInfo[] files = di.GetFiles();
        Array.Sort(files, delegate(FileInfo a, FileInfo b) { return b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc); });

        StringBuilder sb = new StringBuilder();
        sb.Append("[");
        for (int i = 0; i < files.Length; i++)
        {
            if (i > 0) sb.Append(",");
            FileInfo f = files[i];
            sb.Append("{\"name\":\"").Append(EscapeJson(f.Name)).Append("\",");
            sb.Append("\"size\":").Append(f.Length).Append(",");
            sb.Append("\"mtime\":\"").Append(f.LastWriteTime.ToString("yyyy-MM-dd HH:mm")).Append("\"}");
        }
        sb.Append("]");

        byte[] body = Encoding.UTF8.GetBytes(sb.ToString());
        string hdr =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Content-Length: " + body.Length + "\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n";
        byte[] hb = Encoding.ASCII.GetBytes(hdr);
        stream.Write(hb, 0, hb.Length);
        stream.Write(body, 0, body.Length);
        stream.Flush();
    }

    static void HandleFileDownload(Stream stream, string rawFileName)
    {
        string safeName = SanitizeFileName(rawFileName);
        if (safeName == null) { SendHttpText(stream, 400, "Invalid filename"); return; }

        string fullPath = Path.Combine(SharedDirPath, safeName);
        string fullRoot = Path.GetFullPath(SharedDirPath);
        if (!Path.GetFullPath(fullPath).StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) || !File.Exists(fullPath))
        {
            SendHttpText(stream, 404, "File not found");
            return;
        }

        FileInfo fi = new FileInfo(fullPath);
        string encodedName = Uri.EscapeDataString(safeName);
        string hdr =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/octet-stream\r\n" +
            "Content-Disposition: attachment; filename*=UTF-8''" + encodedName + "\r\n" +
            "Last-Modified: " + fi.LastWriteTimeUtc.ToString("R", System.Globalization.CultureInfo.InvariantCulture) + "\r\n" +
            "Content-Length: " + fi.Length + "\r\n" +
            "Connection: close\r\n\r\n";
        byte[] hb = Encoding.ASCII.GetBytes(hdr);
        stream.Write(hb, 0, hb.Length);

        using (FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            byte[] buf = new byte[65536];
            int n;
            while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            {
                stream.Write(buf, 0, n);
            }
        }
        stream.Flush();
        Log("Downloaded: " + safeName);
    }

    static void HandleFileUpload(Stream stream, string headerText, string query)
    {
        Match clMatch = Regex.Match(headerText, @"^Content-Length:\s*(\d+)\r?$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        if (!clMatch.Success) { SendHttpText(stream, 411, "Content-Length required"); return; }

        long contentLength;
        if (!long.TryParse(clMatch.Groups[1].Value, out contentLength) || contentLength < 0 || contentLength > 2147483648L)
        {
            SendHttpText(stream, 400, "Invalid Content-Length");
            return;
        }

        string rawName = GetQueryParam(query, "name");
        string safeName = SanitizeFileName(rawName);
        if (safeName == null) { SendHttpText(stream, 400, "Missing or invalid file name"); return; }

        Directory.CreateDirectory(SharedDirPath);
        string targetPath = GetUniqueTargetPath(SharedDirPath, safeName);

        long remaining = contentLength;
        byte[] buf = new byte[65536];
        using (FileStream fs = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            while (remaining > 0)
            {
                int toRead = (int)Math.Min(buf.Length, remaining);
                int n = stream.Read(buf, 0, toRead);
                if (n <= 0) break;
                fs.Write(buf, 0, n);
                remaining -= n;
            }
        }

        if (remaining > 0)
        {
            SendHttpText(stream, 400, "Incomplete upload");
            return;
        }

        string savedName = Path.GetFileName(targetPath);
        if (remaining == 0) RestoreUploadModifiedTime(targetPath, query);
        Log("Uploaded: " + savedName + " (" + contentLength + " bytes)");
        SendHttpText(stream, 200, savedName);
    }

    static void SendHttpText(Stream stream, int code, string text)
    {
        byte[] body = Encoding.UTF8.GetBytes(text);
        string status = code == 200 ? "200 OK" : (code == 401 ? "401 Unauthorized" : (code == 404 ? "404 Not Found" : "400 Bad Request"));
        string hdr =
            "HTTP/1.1 " + status + "\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            "Content-Length: " + body.Length + "\r\n" +
            "Connection: close\r\n\r\n";
        byte[] hb = Encoding.ASCII.GetBytes(hdr);
        stream.Write(hb, 0, hb.Length);
        stream.Write(body, 0, body.Length);
        stream.Flush();
    }

    static string EscapeJson(string s)
    {
        return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "");
    }

    static string ReadHttpHeaders(Stream stream)
    {
        MemoryStream ms = new MemoryStream();
        int matchState = 0;

        stream.ReadTimeout = 10000;
        while (ms.Length < 16384)
        {
            int b;
            try { b = stream.ReadByte(); }
            catch { return null; }
            if (b == -1) return null;

            ms.WriteByte((byte)b);
            if ((matchState == 0 && b == '\r') ||
                (matchState == 1 && b == '\n') ||
                (matchState == 2 && b == '\r') ||
                (matchState == 3 && b == '\n'))
            {
                matchState++;
                if (matchState == 4) break;
            }
            else
            {
                matchState = (b == '\r') ? 1 : 0;
            }
        }
        stream.ReadTimeout = Timeout.Infinite;
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    static string ComputeWebSocketAcceptKey(string secWebSocketKey)
    {
        const string magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        byte[] hash = SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(secWebSocketKey + magic));
        return Convert.ToBase64String(hash);
    }

    private sealed class TimedWriteLock : IDisposable
    {
        private readonly object _gate;
        private TimedWriteLock(object gate) { _gate = gate; }
        public static TimedWriteLock Enter(object gate)
        {
            if (!Monitor.TryEnter(gate, 15000)) throw new IOException("WebSocket write lock timeout (15 s)");
            return new TimedWriteLock(gate);
        }
        public void Dispose() { Monitor.Exit(_gate); }
    }
    private static int NextBridgeId = 0;
    static void BridgeWebSocketToVnc(Stream wsStream, int vncPort, string ipKey)
    {
        int sessionId = Interlocked.Increment(ref NextBridgeId);
        string session = "[Bridge #" + sessionId + " " + ipKey + "] ";
        long vncToWsBytes = 0, wsToVncBytes = 0;
        string firstClose = "unknown";
        object closeLock = new object();
        TcpClient vncClient = new TcpClient();
        ConfigureSocket(vncClient);
        try
        {
            // The embedded VNC listener starts on a separate thread. A browser
            // may connect before that listener has finished binding its port.
            // Retry only this local startup race, without changing VNC auth.
            for (int attempt = 0; ; attempt++)
            {
                try { vncClient.Connect(VncHost, vncPort); break; }
                catch (SocketException) 
                {
                    if (!StartEmbeddedVnc || attempt >= 9) throw;
                    Thread.Sleep(200);
                }
            }
            Log(session + "Connected to VNC " + VncHost + ":" + vncPort);
        }
        catch (Exception ex)
        {
            Log(session + "VNC backend unavailable at " + VncHost + ":" + vncPort + ": " + ex.Message);
            try { SendWebSocketFrame(wsStream, 0x8, new byte[] { 0x03, 0xF3 }, 2); } catch { }
            return;
        }

        using (vncClient)
        {
            NetworkStream vncStream = vncClient.GetStream();
            object wsWriteLock = new object();
            bool alive = true;
            bool autoClipPush = true;
            int imageWorkerBusy = 0;
            object heartbeatLock = new object();
            int pendingPing = 0, pendingPingTick = 0, pingSequence = 0;
            int lastPongTick = Environment.TickCount;
            int heartbeatTimedOut = 0;
            // Construct the read buffer before any worker can close wsStream.
            // BufferedStream construction checks that the underlying stream is open.
            BufferedStream bufferedWs = new BufferedStream(wsStream, 65536);
            Thread heartbeatThread = new Thread(delegate()
            {
                try
                {
                    while (alive)
                    {
                        Thread.Sleep(15000);
                        if (!alive) break;
                        bool expired;
                        lock (heartbeatLock)
                            expired = pendingPing != 0 && unchecked((uint)(Environment.TickCount - pendingPingTick)) >= 45000U;
                        if (expired)
                        {
                            Interlocked.Exchange(ref heartbeatTimedOut, 1);
                            lock (closeLock) { if (firstClose == "unknown") firstClose = "Heartbeat timeout"; }
                            Log(session + "Heartbeat timeout: no matching pong for 45 seconds");
                            alive = false;
                            try { vncClient.Close(); } catch { }
                            try { wsStream.Close(); } catch { }
                            break;
                        }
                        using (TimedWriteLock.Enter(wsWriteLock))
                        {
                            if (!alive) break;
                            lock (heartbeatLock)
                            {
                                if (pendingPing == 0)
                                {
                                    int seq = ++pingSequence;
                                    byte[] token = BitConverter.GetBytes(seq);
                                    SendWebSocketFrame(wsStream, 0x9, token, token.Length);
                                    pendingPing = seq;
                                    pendingPingTick = Environment.TickCount;
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (alive) Log(session + "Heartbeat stopped: " + ex.Message);
                    alive = false;
                    try { vncClient.Close(); } catch { }
                    try { wsStream.Close(); } catch { }
                }
            });
            heartbeatThread.IsBackground = true;
            heartbeatThread.Start();

            Thread vncToWs = new Thread(delegate()
            {
                byte[] buffer = new byte[262144];
                try
                {
                    while (alive)
                    {
                        int read = vncStream.Read(buffer, 0, buffer.Length);
                        if (read <= 0)
                        {
                            lock (closeLock) { if (firstClose == "unknown") firstClose = "VNC EOF"; }
                            Log(session + "VNC EOF");
                            break;
                        }
                        // Collect immediately available TCP data without waiting for
                        // another packet. One WebSocket/TLS record can carry a whole
                        // RFB update even when TCP split it into smaller reads.
                        while (read < buffer.Length && vncClient.Available > 0)
                        {
                            int n = vncStream.Read(buffer, read,
                                Math.Min(buffer.Length - read, vncClient.Available));
                            if (n <= 0) break;
                            read += n;
                        }
                        using (TimedWriteLock.Enter(wsWriteLock))
                        {
                            if (alive) { SendWebSocketFrame(wsStream, 0x2, buffer, read); Interlocked.Add(ref vncToWsBytes, read); }
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (alive) { lock (closeLock) { if (firstClose == "unknown") firstClose = "VNC->WS exception"; } Log(session + "VNC->WS: " + ex.ToString()); }
                }
                finally
                {
                    alive = false;
                    try { wsStream.Close(); } catch { }
                }
            });
            vncToWs.IsBackground = true;
            vncToWs.Start();

            // Track host text separately for every connected browser.
            string lastAutoHostSignature = "";
            Thread clipWatcher = new Thread(delegate()
            {
                try
                {
                    while (alive)
                    {
                        Thread.Sleep(600);
                        if (!alive || !autoClipPush) continue;
                        byte clipSub;
                        byte[] clipBytes;
                        if (TryBuildHostClipboardPacket(true, true, out clipSub, out clipBytes) && clipSub == ClipTypeText && clipBytes != null)
                        {
                                                        string sig = "T:" + ComputeHash(clipBytes);
                            if (sig == lastAutoHostSignature) continue;
                            lastAutoHostSignature = sig;
                            Log(session + "Auto clipboard: host text changed (" + clipBytes.Length + " bytes); sending to browser");
byte[] pkt = WrapClipboardWsFrame(clipSub, clipBytes);
                            using (TimedWriteLock.Enter(wsWriteLock))
                            {
                                if (alive) SendWebSocketFrame(wsStream, 0x2, pkt, pkt.Length);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (alive) Log("ClipWatcher error: " + ex.ToString());
                }
            });
            clipWatcher.IsBackground = true;
            clipWatcher.Start();

            byte[] hdrBuf = new byte[14];
            try
            {
                while (alive)
                {
                    int opcode;
                    byte[] payload = ReadWebSocketFrame(bufferedWs, hdrBuf, out opcode, wsStream, wsWriteLock);
                    if (payload == null)
                    {
                        if (alive) Log("WebSocket read ended or returned null frame");
                        break;
                    }
                    if (opcode == 0x8)
                    {
                        lock (closeLock) { if (firstClose == "unknown") firstClose = "Browser close frame"; }
                        Log(session + "Browser sent WebSocket close frame");
                        break;
                    }
                    if (opcode == 0xA)
                    {
                        if (payload.Length == 4)
                        {
                            int token = BitConverter.ToInt32(payload, 0);
                            lock (heartbeatLock)
                            {
                                if (pendingPing != 0 && token == pendingPing)
                                { pendingPing = 0; lastPongTick = Environment.TickCount; }
                            }
                        }
                        continue;
                    }
                    if (opcode == 0x9)
                    {
                        using (TimedWriteLock.Enter(wsWriteLock))
                        {
                            if (alive) SendWebSocketFrame(wsStream, 0xA, payload, payload.Length);
                        }
                        continue;
                    }
                    if (opcode == 0x2 || opcode == 0x1)
                    {
                        if (payload.Length >= 6 && payload[0] == ClipMarker)
                        {
                            byte clipSub = payload[1];
                            int clipLen = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];
                            if (clipLen < 0 || clipLen > MaxClipboardImageBytes || (long)clipLen + 6 != payload.Length)
                            {
                                SendClipboardAck(wsStream, wsWriteLock, false, "Invalid clipboard packet length");
                                continue;
                            }
                            if (clipSub == ClipReqSnapshot)
                            {
                                byte snapSub;
                                byte[] snapBytes;
                                if (TryBuildHostClipboardPacket(false, false, out snapSub, out snapBytes) && snapBytes != null)
                                {
                                    byte[] pkt = WrapClipboardWsFrame(snapSub, snapBytes);
                                    using (TimedWriteLock.Enter(wsWriteLock))
                                    {
                                        if (alive) SendWebSocketFrame(wsStream, 0x2, pkt, pkt.Length);
                                    }
                                }
                                else
                                {
                                    Log(session + "Clipboard snapshot unavailable (empty, busy, or unsupported format)");
                                    SendClipboardAck(wsStream, wsWriteLock, false,
                                        "Host clipboard could not be read; check host Status Log for exact error and Windows session");
                                }
                            }
                            else if (clipSub == 0x04)
                            {
                                autoClipPush = (clipLen >= 1 && payload[6] != 0);
                            }
                            else if (clipSub == ClipTypeText && clipLen >= 0 && 6 + clipLen <= payload.Length)
                            {
                                byte[] clipBody = new byte[clipLen];
                                if (clipLen > 0) Buffer.BlockCopy(payload, 6, clipBody, 0, clipLen);
                                SetHostClipboardText(Encoding.UTF8.GetString(clipBody));
                            }
                            else if (clipSub == ClipTypeImagePng)
                            {
                                if (clipLen < 8 || clipLen > MaxClipboardImageBytes)
                                {
                                    SendClipboardAck(wsStream, wsWriteLock, false, "PNG must be 8 bytes to 32 MiB");
                                }
                                else if (Interlocked.CompareExchange(ref imageWorkerBusy, 1, 0) != 0)
                                {
                                    SendClipboardAck(wsStream, wsWriteLock, false, "Previous image still processing");
                                }
                                else
                                {
                                    byte[] imgBody = new byte[clipLen];
                                    Buffer.BlockCopy(payload, 6, imgBody, 0, clipLen);
                                    Log("Received PNG frame: " + clipLen + " bytes from " + ipKey);
                                    Thread imageWorker = new Thread(delegate()
                                    {
                                        try
                                        {
                                            string error = SetHostClipboardImagePng(imgBody);
                                            SendClipboardAck(wsStream, wsWriteLock, error == null,
                                                error == null ? "Image placed on Windows clipboard" : error);
                                        }
                                        finally { Interlocked.Exchange(ref imageWorkerBusy, 0); }
                                    });
                                    imageWorker.IsBackground = true;
                                    imageWorker.SetApartmentState(ApartmentState.STA);
                                    imageWorker.Start();
                                }
                            }
                            continue;
                        }
                        vncStream.Write(payload, 0, payload.Length);
                        Interlocked.Add(ref wsToVncBytes, payload.Length);
                    }
                }
            }
            catch (Exception ex)
            {
                if (alive) { lock (closeLock) { if (firstClose == "unknown") firstClose = "WS->VNC exception"; }
                    // Expected peer resets are represented by the normal bridge-close summary.
                    IOException io = ex as IOException;
                    SocketException socket = ex as SocketException;
                    if (io != null) socket = io.InnerException as SocketException;
                    if (socket == null || socket.SocketErrorCode != SocketError.ConnectionReset)
                        Log(session + "WS->VNC: " + ex.Message);
                }
            }
            finally
            {
                alive = false;
                try { vncClient.Close(); } catch { }
                try { wsStream.Close(); } catch { }
                Log(session + "Closed; heartbeatTimedOut=" + (Interlocked.CompareExchange(ref heartbeatTimedOut, 0, 0) != 0) +
                    "; lastPongAgeMs=" + unchecked((uint)(Environment.TickCount - lastPongTick)) +
                    "; firstClose=" + firstClose + "; VNC->WS bytes=" + Interlocked.Read(ref vncToWsBytes) + "; WS->VNC bytes=" + Interlocked.Read(ref wsToVncBytes));
            }
        }
    }

    // Reassembles fragmented WebSocket messages. Control frames can interrupt fragments.
    static byte[] ReadWebSocketFrame(Stream stream, byte[] hdrBuf, out int opcode, Stream replyStream, object replyLock)
    {
        opcode = 0;
        using (MemoryStream message = new MemoryStream())
        {
            int messageOpcode = 0;
            while (true)
            {
                if (!ReadExact(stream, hdrBuf, 0, 2)) return null;
                bool fin = (hdrBuf[0] & 0x80) != 0;
                int op = hdrBuf[0] & 15;
                if ((hdrBuf[0] & 0x70) != 0) throw new IOException("Unsupported WebSocket RSV bits");
                bool masked = (hdrBuf[1] & 0x80) != 0;
                if (!masked) throw new IOException("Unmasked browser WebSocket frame");
                ulong len = (ulong)(hdrBuf[1] & 127);
                if (len == 126)
                {
                    if (!ReadExact(stream, hdrBuf, 2, 2)) return null;
                    len = (ulong)((hdrBuf[2] << 8) | hdrBuf[3]);
                }
                else if (len == 127)
                {
                    if (!ReadExact(stream, hdrBuf, 2, 8)) return null;
                    len = 0;
                    for (int i = 0; i < 8; i++) len = (len << 8) | hdrBuf[2 + i];
                }
                bool control = op >= 8;
                if (len > 33554438UL || (control && (!fin || len > 125)) ||
                    (!control && len + (ulong)message.Length > 33554438UL))
                    throw new IOException("Oversized or invalid WebSocket frame");
                byte[] mask = new byte[4];
                if (!ReadExact(stream, mask, 0, 4)) return null;
                byte[] data = new byte[(int)len];
                if (data.Length > 0 && !ReadExact(stream, data, 0, data.Length)) return null;
                for (int i = 0; i < data.Length; i++) data[i] ^= mask[i & 3];
                if (control)
                {
                    if (op == 9) // Respond to ping immediately, even during fragmentation.
                    {
                        using (TimedWriteLock.Enter(replyLock)) { SendWebSocketFrame(replyStream, 0xA, data, data.Length); }
                        continue;
                    }
                    opcode = op;
                    return data;
                }
                if (op == 1 || op == 2)
                {
                    if (messageOpcode != 0) throw new IOException("Nested WebSocket message");
                    messageOpcode = op;
                }
                else if (op != 0 || messageOpcode == 0)
                    throw new IOException("Unexpected WebSocket continuation");
                message.Write(data, 0, data.Length);
                if (fin) { opcode = messageOpcode; return message.ToArray(); }
            }
        }
    }

    [ThreadStatic] private static byte[] WebSocketWriteScratch;

    static void SendWebSocketFrame(Stream stream, int opcode, byte[] payload, int len)
    {
        byte[] header;
        if (len <= 125)
        {
            header = new byte[2];
            header[0] = (byte)(0x80 | opcode);
            header[1] = (byte)len;
        }
        else if (len <= 65535)
        {
            header = new byte[4];
            header[0] = (byte)(0x80 | opcode);
            header[1] = 126;
            header[2] = (byte)((len >> 8) & 0xFF);
            header[3] = (byte)(len & 0xFF);
        }
        else
        {
            header = new byte[10];
            header[0] = (byte)(0x80 | opcode);
            header[1] = 127;
            long l = len;
            for (int i = 7; i >= 0; i--)
            {
                header[2 + i] = (byte)(l & 0xFF);
                l >>= 8;
            }
        }
        // Small and typical framebuffer fragments go out as one TLS write;
        // reuse storage on each writer thread instead of allocating per packet.
        // Large clipboard/file payloads avoid an extra giant copy.
        int total = header.Length + len;
        if (total <= 262154)
        {
            if (WebSocketWriteScratch == null || WebSocketWriteScratch.Length < total)
                WebSocketWriteScratch = new byte[Math.Max(32768, total)];
            Buffer.BlockCopy(header, 0, WebSocketWriteScratch, 0, header.Length);
            if (len > 0) Buffer.BlockCopy(payload, 0, WebSocketWriteScratch, header.Length, len);
            stream.Write(WebSocketWriteScratch, 0, total);
        }
        else
        {
            stream.Write(header, 0, header.Length);
            if (len > 0) stream.Write(payload, 0, len);
        }
    }

    static bool ReadExact(Stream stream, byte[] buf, int offset, int count)
    {
        int end = offset + count;
        while (offset < end)
        {
            int n = stream.Read(buf, offset, end - offset);
            if (n <= 0) return false;
            offset += n;
        }
        return true;
    }

    unsafe class EmbeddedVncServer
    {
        private readonly IPAddress _bindAddr;
        private readonly int _port;
        private readonly string _password;

private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
private const uint KEYEVENTF_KEYUP = 0x0002;
private const uint KEYEVENTF_UNICODE = 0x0004;

        private static int MinFrameIntervalMs { get { return Math.Max(1, 1000 / ConfiguredMaxFps); } }

private static bool IsExtendedVirtualKey(byte vk)
{
    return vk == 0x21 || // Page Up
           vk == 0x22 || // Page Down
           vk == 0x23 || // End
           vk == 0x24 || // Home
           vk == 0x25 || // Left Arrow
           vk == 0x26 || // Up Arrow
           vk == 0x27 || // Right Arrow
           vk == 0x28 || // Down Arrow
           vk == 0x2D || // Insert
           vk == 0x2E || vk == 0x5B || vk == 0x5C || vk == 0x5D;   // Delete / Windows / Menu
}

        public EmbeddedVncServer(IPAddress bindAddr, int port, string password)
        {
            _bindAddr = bindAddr;
            _port = port;
            _password = password ?? "";
        }

        public void Run()
        {
            TcpListener vncListener = new TcpListener(_bindAddr, _port);
            try
            {
                vncListener.Start();
                Log("Embedded VNC server listening on " + _bindAddr + ":" + _port);
            }
            catch (SocketException ex)
            {
                Log("Embedded VNC server failed to bind " + _bindAddr + ":" + _port + ": " + ex.Message);
                return;
            }

            while (true)
            {
                try
                {
                    TcpClient c = vncListener.AcceptTcpClient();
                    ConfigureSocket(c);
                    Thread t = new Thread(delegate() { try { ServeClient(c); } catch (Exception ex) { Log("Embedded client error: " + ex.Message); } finally { try { c.Close(); } catch { } } });
                    t.IsBackground = true;
                    t.Start();
                }
                catch { }
            }
        }

        private sealed class DibSectionCapturer : IDisposable
        {
            private IntPtr _hScreenDc = IntPtr.Zero;
            private IntPtr _hMemDc = IntPtr.Zero;
            private IntPtr _hDib = IntPtr.Zero;
            private IntPtr _hOld = IntPtr.Zero;
            private IntPtr _pixelsPtr = IntPtr.Zero;
            private int _w = 0;
            private int _h = 0;

            public int Width { get { return _w; } }
            public int Height { get { return _h; } }
            public IntPtr PixelsPtr { get { return _pixelsPtr; } }

            public bool CaptureToDib()
            {
                int w = GetSystemMetrics(SM_CXSCREEN);
                int h = GetSystemMetrics(SM_CYSCREEN);
                if (w <= 0) w = 800;
                if (h <= 0) h = 600;

                if (_hMemDc == IntPtr.Zero || w != _w || h != _h)
                {
                    ReleaseResources();
                    _w = w;
                    _h = h;
                    _hScreenDc = GetDC(IntPtr.Zero);
                    _hMemDc = CreateCompatibleDC(_hScreenDc);

                    BITMAPINFO bmi = new BITMAPINFO();
                    bmi.bmiHeader.biSize = (uint)Marshal.SizeOf(typeof(BITMAPINFOHEADER));
                    bmi.bmiHeader.biWidth = _w;
                    bmi.bmiHeader.biHeight = -_h;
                    bmi.bmiHeader.biPlanes = 1;
                    bmi.bmiHeader.biBitCount = 32;
                    bmi.bmiHeader.biCompression = BI_RGB;

                    _hDib = CreateDIBSection(_hScreenDc, ref bmi, DIB_RGB_COLORS, out _pixelsPtr, IntPtr.Zero, 0);
                    if (_hDib == IntPtr.Zero || _pixelsPtr == IntPtr.Zero)
                    {
                        ReleaseResources();
                        return false;
                    }
                    _hOld = SelectObject(_hMemDc, _hDib);
                }

                if (!BitBlt(_hMemDc, 0, 0, _w, _h, _hScreenDc, 0, 0, SRCCOPY))
                {
                    ReleaseResources();
                    return false;
                }
                return true;
            }

            private void ReleaseResources()
            {
                if (_hMemDc != IntPtr.Zero && _hOld != IntPtr.Zero)
                {
                    SelectObject(_hMemDc, _hOld);
                    _hOld = IntPtr.Zero;
                }
                if (_hDib != IntPtr.Zero)
                {
                    DeleteObject(_hDib);
                    _hDib = IntPtr.Zero;
                }
                if (_hMemDc != IntPtr.Zero)
                {
                    DeleteDC(_hMemDc);
                    _hMemDc = IntPtr.Zero;
                }
                if (_hScreenDc != IntPtr.Zero)
                {
                    ReleaseDC(IntPtr.Zero, _hScreenDc);
                    _hScreenDc = IntPtr.Zero;
                }
                _pixelsPtr = IntPtr.Zero;
            }

            public void Invalidate()
            {
                ReleaseResources();
            }

            public void Dispose()
            {
                ReleaseResources();
            }
        }

        // Operates exclusively on the VNC client capture thread. That thread
        // creates no windows/hooks (SetThreadDesktop cannot move such threads).
        // Opening Winlogon is subject to Windows desktop ACLs; elevation alone
        // does not guarantee that this call succeeds.
        private sealed class InputDesktopMonitor : IDisposable
        {
            private readonly IntPtr _initialDesktop = GetThreadDesktop(GetCurrentThreadId());
            private IntPtr _assignedHandle = IntPtr.Zero;
            private string _assignedName = null;
            private string _lastStatus = null;
            private int _lastStatusTick;

            private void Status(string tag, string status)
            {
                int now = Environment.TickCount;
                if (status != _lastStatus || unchecked((uint)(now - _lastStatusTick)) >= 30000u)
                {
                    _lastStatus = status;
                    _lastStatusTick = now;
                    Log(tag + status);
                }
            }

            public void CaptureFailed(string tag)
            {
                Status(tag, "Cannot capture active desktop (GDI capture failed); showing unavailable screen");
            }

            public bool Prepare(DibSectionCapturer capturer, string tag, out bool changed)
            {
                changed = false;
                // Only request rights required to read and attach to the
                // desktop, not access to the whole window station or system.
                IntPtr input = OpenInputDesktop(0, false,
                    DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_WRITEOBJECTS);
                if (input == IntPtr.Zero)
                {
                    Status(tag, "Cannot open active input desktop (Win32 " + Marshal.GetLastWin32Error() + "); showing unavailable screen");
                    return false;
                }

                bool retain = false;
                try
                {
                    string name = DesktopName(input);
                    if (name == null)
                    {
                        Status(tag, "Cannot identify active input desktop (Win32 " + Marshal.GetLastWin32Error() + ")");
                        return false;
                    }
                    if (_assignedName == name)
                    {
                        _lastStatus = null;
                        return true;
                    }

                    // All screen DCs and DIBs are desktop-specific. Release
                    // them BEFORE switching, then build fresh ones afterward.
                    capturer.Invalidate();
                    IntPtr threadDesktop = GetThreadDesktop(GetCurrentThreadId());
                    string threadName = threadDesktop != IntPtr.Zero ? DesktopName(threadDesktop) : null;
                    if (!string.Equals(threadName, name, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!SetThreadDesktop(input))
                        {
                            Status(tag, "Cannot attach capture thread to input desktop '" + name +
                                "' (Win32 " + Marshal.GetLastWin32Error() + "); showing unavailable screen");
                            return false;
                        }
                    }
                    // The previously assigned handle is not closed until the
                    // thread no longer uses it. CloseDesktop may reject closing
                    // a handle attached to this thread; the OS closes the final
                    // assigned handle on thread exit.
                    if (_assignedHandle != IntPtr.Zero && _assignedHandle != input)
                        CloseDesktop(_assignedHandle);
                    _assignedHandle = input;
                    _assignedName = name;
                    retain = true;
                    changed = true;
                    _lastStatus = null;
                    Log(tag + "Capture desktop now '" + name + "'");
                    return true;
                }
                finally
                {
                    if (!retain) CloseDesktop(input);
                }
            }

            public void Dispose()
            {
                // Restore the thread's original desktop before releasing the
                // last OpenInputDesktop handle. Never switch the process or
                // manipulate system desktop ACLs.
                if (_initialDesktop != IntPtr.Zero)
                    SetThreadDesktop(_initialDesktop);
                if (_assignedHandle != IntPtr.Zero)
                {
                    CloseDesktop(_assignedHandle);
                    _assignedHandle = IntPtr.Zero;
                }
            }

            private static string DesktopName(IntPtr handle)
            {
                StringBuilder name = new StringBuilder(256);
                uint required;
                return GetUserObjectInformation(handle, UOI_NAME, name,
                    (uint)(name.Capacity * 2), out required) ? name.ToString() : null;
            }
        }

        // Used if Windows refuses access to the UAC desktop. A connected
        // browser receives a clear status screen, never a stale Default desktop
        // image or a broken RFB handshake. No security restrictions are bypassed.
        private static byte[] MakeUnavailableScreen(int w, int h)
        {
            using (Bitmap bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                using (Brush title = new SolidBrush(Color.White))
                using (Brush detail = new SolidBrush(Color.LightGray))
                using (Font large = new Font("Segoe UI", 19, FontStyle.Bold))
                using (Font small = new Font("Segoe UI", 12))
                {
                    g.Clear(Color.FromArgb(28, 32, 42));
                    g.DrawString("Windows secure desktop / UAC", large, title,
                        new RectangleF(20, 25, Math.Max(1, w - 40), 80));
                    g.DrawString("Screen capture is unavailable with current Windows permissions.\n" +
                        "Approve or cancel the prompt locally or through your backup remote tool.\n" +
                        "WebVNC remains connected and will recover automatically.",
                        small, detail, new RectangleF(20, 120, Math.Max(1, w - 40), Math.Max(1, h - 135)));
                }
                Rectangle rect = new Rectangle(0, 0, w, h);
                BitmapData data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
                try
                {
                    byte[] result = new byte[w * h * 4];
                    for (int y = 0; y < h; y++)
                        Marshal.Copy(IntPtr.Add(data.Scan0, y * data.Stride), result, y * w * 4, w * 4);
                    return result;
                }
                finally { bmp.UnlockBits(data); }
            }
        }

        private struct RemoteInputEvent
        {
            public bool IsKey;
            public bool KeyDown;
            public uint Keysym;
            public int Mask, X, Y;
        }

        private static ImageCodecInfo GetJpegCodec()
        {
            ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
            for (int i = 0; i < codecs.Length; i++)
            {
                if (codecs[i].FormatID == ImageFormat.Jpeg.Guid) return codecs[i];
            }
            return null;
        }

        private static int NextVncClientId = 0;
        private void ServeClient(TcpClient client)
        {
            int authSessionId = Interlocked.Increment(ref NextVncClientId);
            string authTag = "[VNC #" + authSessionId + "] ";
            string proxyIp = GetClientIpKey(client.Client.RemoteEndPoint);
            using (client)
            using (DibSectionCapturer capturer = new DibSectionCapturer())
            using (InputDesktopMonitor desktop = new InputDesktopMonitor())
            {
                bool desktopChanged;
                bool available = desktop.Prepare(capturer, authTag, out desktopChanged);
                NetworkStream stream = client.GetStream();
                stream.WriteTimeout = 15000;
                stream.ReadTimeout = 15000;

                int width = 0;
                int height = 0;

                try
                {
                    byte[] verBytes = Encoding.ASCII.GetBytes("RFB 003.008\n");
                    stream.Write(verBytes, 0, verBytes.Length);
                    stream.Flush();

                    byte[] clientVer = new byte[12];
                    if (!ReadExact(stream, clientVer, 0, 12)) return;

                    bool useVncAuth = _password.Length > 0;
                    if (useVncAuth)
                    {
                        stream.Write(new byte[] { 1, 2 }, 0, 2);
                        stream.Flush();

                        int chosen = stream.ReadByte();
                        if (chosen != 2) {
                            Log(authTag + "Invalid security selection: 0x" + chosen.ToString("X2") + (chosen == 82 ? " (RFB greeting byte)" : ""));
                            return;
                        }

                        byte[] challenge = new byte[16];
                        RandomNumberGenerator.Create().GetBytes(challenge);
                        stream.Write(challenge, 0, 16);
                        stream.Flush();

                        byte[] response = new byte[16];
                        if (!ReadExact(stream, response, 0, 16)) { Log(authTag + "Disconnected before authentication response"); return; }

                        EnforceAuthDelay(proxyIp);

                        byte[] expected = ComputeVncAuthResponse(challenge, _password);
                        int diff = 0;
                        for (int i = 0; i < 16; i++) diff |= response[i] ^ expected[i];

                        if (diff != 0)
                        {
                            Log(authTag + "Incorrect VNC authentication response (password not logged)");
                            RecordAuthFailure(proxyIp);
                            EnforceAuthDelay(proxyIp);
                            uint failCode = 1u;
                            stream.Write(ToBigEndian32(failCode), 0, 4);
                            byte[] reason = Encoding.ASCII.GetBytes("Authentication failed");
                            stream.Write(ToBigEndian32((uint)reason.Length), 0, 4);
                            stream.Write(reason, 0, reason.Length);
                            stream.Flush();
                            return;
                        }

                        ClearAuthFailures(proxyIp);
                        Log(authTag + "Authentication succeeded");
                        stream.Write(ToBigEndian32(0u), 0, 4);
                        stream.Flush();
                    }
                    else
                    {
                        stream.Write(new byte[] { 1, 1 }, 0, 2);
                        stream.Flush();

                        int chosen = stream.ReadByte();
                        if (chosen != 1) return;

                        stream.Write(ToBigEndian32(0u), 0, 4);
                        stream.Flush();
                    }

                    stream.ReadTimeout = Timeout.Infinite;

                    int sharedFlag = stream.ReadByte();
                    if (sharedFlag < 0) return;

                    // The RFB handshake must complete even during a UAC
                    // prompt. Do not drop the client when BitBlt is denied.
                    available = desktop.Prepare(capturer, authTag, out desktopChanged);
                    if (available) available = capturer.CaptureToDib();
                    width = available ? capturer.Width : GetSystemMetrics(SM_CXSCREEN);
                    height = available ? capturer.Height : GetSystemMetrics(SM_CYSCREEN);
                    if (width <= 0) width = 800;
                    if (height <= 0) height = 600;

                    string desktopName = Environment.MachineName + " Screen";
                    byte[] nameBytes = Encoding.UTF8.GetBytes(desktopName);

                    MemoryStream initMs = new MemoryStream();
                    WriteU16BE(initMs, (ushort)width);
                    WriteU16BE(initMs, (ushort)height);
                    initMs.WriteByte(32);
                    initMs.WriteByte(24);
                    initMs.WriteByte(0);
                    initMs.WriteByte(1);
                    WriteU16BE(initMs, 255);
                    WriteU16BE(initMs, 255);
                    WriteU16BE(initMs, 255);
                    initMs.WriteByte(16);
                    initMs.WriteByte(8);
                    initMs.WriteByte(0);
                    initMs.Write(new byte[3], 0, 3);
                    WriteU32BE(initMs, (uint)nameBytes.Length);
                    initMs.Write(nameBytes, 0, nameBytes.Length);

                    byte[] initBytes = initMs.ToArray();
                    stream.Write(initBytes, 0, initBytes.Length);
                    stream.Flush();
                }
                catch (IOException)
                {
                    return;
                }
                catch (SocketException)
                {
                    return;
                }

                object stateLock = new object();
                bool pendingUpdate = false;
                bool incrementalReq = false;
                bool clientUse16Bit = true;
                int clientRedShift = 11;
                bool clientSupportsTight = false;
                bool clientSupportsRre = false;
                long jpegQuality = 75L;
                bool running = true;
                int prevButtonMask = 0;
                Queue<RemoteInputEvent> inputQueue = new Queue<RemoteInputEvent>();
                int inputAvailable = available ? 1 : 0;

                Thread readerThread = new Thread(delegate()
                {
                    try
                    {
                        while (running)
                        {
                            int msgType = stream.ReadByte();
                            if (msgType < 0) break;

                            if (msgType == 0)
                            {
                                byte[] buf = new byte[19];
                                if (!ReadExact(stream, buf, 0, 19)) break;
                                int bpp = buf[3];
                                int rShift = buf[13];
                                lock (stateLock)
                                {
                                    clientUse16Bit = (bpp == 16);
                                    clientRedShift = rShift;
                                }
                            }
                            else if (msgType == 2)
                            {
                                byte[] hdr = new byte[3];
                                if (!ReadExact(stream, hdr, 0, 3)) break;
                                int numEnc = (hdr[1] << 8) | hdr[2];
                                if (numEnc > 0 && numEnc < 256)
                                {
                                    byte[] encBuf = new byte[numEnc * 4];
                                    if (!ReadExact(stream, encBuf, 0, encBuf.Length)) break;
                                    bool hasTight = false;
                                    bool hasRre = false;
                                    long q = jpegQuality;
                                    for (int i = 0; i < numEnc; i++)
                                    {
                                        int enc = (int)ReadU32BE(encBuf, i * 4);
                                        if (enc == 7) hasTight = true;
                                        if (enc == 2) hasRre = true;
                                        if (enc >= -32 && enc <= -23)
                                        {
                                            int level = enc - (-32);
                                            q = 30L + (level * 7L);
                                        }
                                    }
                                    lock (stateLock)
                                    {
                                        clientSupportsTight = hasTight;
                                        clientSupportsRre = hasRre;
                                        jpegQuality = q;
                                    }
                                }
                            }
                            else if (msgType == 3)
                            {
                                byte[] req = new byte[9];
                                if (!ReadExact(stream, req, 0, 9)) break;
                                bool inc = req[0] != 0;
                                lock (stateLock)
                                {
                                    pendingUpdate = true;
                                    if (!inc) incrementalReq = false;
                                }
                            }
                            else if (msgType == 4)
                            {
                                byte[] ev = new byte[7];
                                if (!ReadExact(stream, ev, 0, 7)) break;
                                bool down = ev[0] != 0;
                                uint keysym = ReadU32BE(ev, 3);
                                // Do not send blind input while the capture
                                // thread has no access to the active desktop.
                                if (Interlocked.CompareExchange(ref inputAvailable, 0, 0) != 0)
                                {
                                    lock (stateLock)
                                        if (inputQueue.Count < 256)
                                            inputQueue.Enqueue(new RemoteInputEvent { IsKey = true, KeyDown = down, Keysym = keysym });
                                }
                            }
                            else if (msgType == 5)
                            {
                                byte[] ev = new byte[5];
                                if (!ReadExact(stream, ev, 0, 5)) break;
                                int mask = ev[0];
                                int x = (ev[1] << 8) | ev[2];
                                int y = (ev[3] << 8) | ev[4];
                                if (Interlocked.CompareExchange(ref inputAvailable, 0, 0) != 0)
                                {
                                    lock (stateLock)
                                        if (inputQueue.Count < 256)
                                            inputQueue.Enqueue(new RemoteInputEvent { Mask = mask, X = x, Y = y });
                                }
                            }
                            else if (msgType == 6)
                            {
                                byte[] hdr = new byte[7];
                                if (!ReadExact(stream, hdr, 0, 7)) break;
                                uint len = ReadU32BE(hdr, 3);
                                if (len > 0 && len < 1048576)
                                {
                                    byte[] txt = new byte[(int)len];
                                    if (!ReadExact(stream, txt, 0, txt.Length)) break;
                                }
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        running = false;
                        try { stream.Close(); } catch { }
                    }
                });
                readerThread.IsBackground = true;
                readerThread.Start();

                byte[] prevFrame = null;
                byte[] outPacket = new byte[1920 * 1080 * 2 + 4096];
                ImageCodecInfo jpegCodec = GetJpegCodec();
                MemoryStream jpegMs = new MemoryStream(262144);
                int lastSendTick = Environment.TickCount - MinFrameIntervalMs;
                byte[] unavailableScreen = null;
                int unavailableW = 0, unavailableH = 0;
                bool lastFrameWasAvailable = available;
                bool refreshAfterDesktopSwitch = false;
                int lastDesktopPollTick = Environment.TickCount - 100;
                int unchangedSleepMs = 5;
                long diagFrames = 0, diagBytes = 0, diagCaptureMs = 0, diagEncodeMs = 0, diagSendMs = 0;
                int diagLastTick = Environment.TickCount;
                int workStage = 0; // 0=idle, 1=capture, 2=encode, 3=write
                int workStageTick = Environment.TickCount;
                Thread stallMonitor = new Thread(delegate()
                {
                    bool warned = false;
                    while (running)
                    {
                        Thread.Sleep(2000);
                        int stage = Interlocked.CompareExchange(ref workStage, 0, 0);
                        int age = unchecked(Environment.TickCount - Interlocked.CompareExchange(ref workStageTick, 0, 0));
                        if (stage != 0 && age > 10000 && !warned)
                        {
                            warned = true;
                            Log(authTag + "CAPTURE WATCHDOG: " +
                                (stage == 1 ? "desktop capture" : stage == 2 ? "frame encoding" : "VNC socket write") +
                                " stalled for " + age + " ms; " + ProcessSummary());
                        }
                        else if (warned && (stage == 0 || age < 2000))
                        {
                            warned = false;
                            Log(authTag + "CAPTURE WATCHDOG: worker recovered; " + ProcessSummary());
                        }
                    }
                });
                stallMonitor.IsBackground = true;
                stallMonitor.Start();
                while (running)
                {
                    // Detect desktop changes even when a client has not asked
                    // for a new frame; gate input before dispatching it. A
                    // failed OpenInputDesktop never permits blind input.
                    int now = Environment.TickCount;
                    if (unchecked((uint)(now - lastDesktopPollTick)) >= 100u)
                    {
                        lastDesktopPollTick = now;
                        bool changedNow;
                        bool canAccess = desktop.Prepare(capturer, authTag, out changedNow);
                        if (changedNow) refreshAfterDesktopSwitch = true;
                        // A newly attached desktop is not input-ready until
                        // a capture actually succeeds on that desktop.
                        Interlocked.Exchange(ref inputAvailable,
                            canAccess && !changedNow && lastFrameWasAvailable ? 1 : 0);
                        if (!canAccess)
                        {
                            lock (stateLock) inputQueue.Clear();
                            prevButtonMask = 0;
                        }
                    }
                    // All input is injected on the same thread as screen
                    // capture, after it attaches to the active desktop. The
                    // socket reader never injects from its Default desktop.
                    if (Interlocked.CompareExchange(ref inputAvailable, 0, 0) != 0)
                    {
                        RemoteInputEvent[] commands;
                        lock (stateLock)
                        {
                            commands = inputQueue.ToArray();
                            inputQueue.Clear();
                        }
                        for (int i = 0; i < commands.Length; i++)
                        {
                            RemoteInputEvent cmd = commands[i];
                            if (cmd.IsKey) InjectKey(cmd.Keysym, cmd.KeyDown);
                            else InjectPointer(cmd.X, cmd.Y, cmd.Mask, ref prevButtonMask, width, height);
                        }
                    }
                    else
                    {
                        lock (stateLock) inputQueue.Clear();
                        prevButtonMask = 0;
                    }

                    bool sendNow = false;
                    bool inc = true;
                    bool use16 = true;
                    int rShift = 11;
                    bool useTight = false;
                    bool useRre = false;
                    long qLevel = 75L;

                    lock (stateLock)
                    {
                        if (pendingUpdate)
                        {
                            sendNow = true;
                            inc = incrementalReq;
                            use16 = clientUse16Bit;
                            rShift = clientRedShift;
                            useTight = clientSupportsTight && (jpegCodec != null);
                            useRre = clientSupportsRre;
                            qLevel = jpegQuality;
                            pendingUpdate = false;
                            incrementalReq = true;
                        }
                    }

                    if (!sendNow)
                    {
                        Thread.Sleep(2);
                        continue;
                    }

                    int elapsed = unchecked(Environment.TickCount - lastSendTick);
                    if (elapsed < MinFrameIntervalMs)
                    {
                        Thread.Sleep(MinFrameIntervalMs - elapsed);
                    }

                    Interlocked.Exchange(ref workStageTick, Environment.TickCount);
                    Interlocked.Exchange(ref workStage, 1);
                    Stopwatch perfTimer = PerfDiagnostics ? Stopwatch.StartNew() : null;
                    available = desktop.Prepare(capturer, authTag, out desktopChanged);
                    if (desktopChanged) refreshAfterDesktopSwitch = true;
                    if (available && !capturer.CaptureToDib())
                    {
                        available = false;
                        capturer.Invalidate();
                        desktop.CaptureFailed(authTag);
                    }
                    Interlocked.Exchange(ref inputAvailable, available ? 1 : 0);
                    if (!available)
                    {
                        lock (stateLock) inputQueue.Clear();
                        prevButtonMask = 0;
                    }

                    int curW = available ? capturer.Width : width;
                    int curH = available ? capturer.Height : height;
                    int totalBytes = curW * curH * 4;
                    if (curW != width || curH != height || refreshAfterDesktopSwitch ||
                        lastFrameWasAvailable != available || prevFrame == null || prevFrame.Length != totalBytes)
                    {
                        width = curW;
                        height = curH;
                        prevFrame = new byte[totalBytes];
                        inc = false;
                    }
                    lastFrameWasAvailable = available;
                    refreshAfterDesktopSwitch = false;
                    if (perfTimer != null) { diagCaptureMs += perfTimer.ElapsedMilliseconds; perfTimer.Restart(); }
                    Interlocked.Exchange(ref workStageTick, Environment.TickCount);
                    Interlocked.Exchange(ref workStage, 2);
                    int packetLen;
                    if (available)
                    {
                        packetLen = EncodeHybrid2DFrame(
                            capturer.PixelsPtr, prevFrame, inc, width, height,
                            use16, rShift == 0, useTight, jpegCodec, qLevel, jpegMs, useRre, ref outPacket);
                    }
                    else
                    {
                        if (unavailableScreen == null || unavailableW != width || unavailableH != height)
                        {
                            unavailableScreen = MakeUnavailableScreen(width, height);
                            unavailableW = width;
                            unavailableH = height;
                        }
                        fixed (byte* fallback = unavailableScreen)
                        {
                            packetLen = EncodeHybrid2DFrame(
                                (IntPtr)fallback, prevFrame, inc, width, height,
                                use16, rShift == 0, false, jpegCodec, qLevel, jpegMs, useRre, ref outPacket);
                        }
                    }

                    if (perfTimer != null) { diagEncodeMs += perfTimer.ElapsedMilliseconds; perfTimer.Restart(); }
                    Interlocked.Exchange(ref workStage, 0);
                    if (packetLen == 0)
                    {
                        // Unchanged desktops need not be captured hundreds of times
                        // per second. Short sleeps after activity preserve responsiveness.
                        Thread.Sleep(unchangedSleepMs);
                        unchangedSleepMs = Math.Min(40, unchangedSleepMs + 5);
                        lock (stateLock)
                        {
                            pendingUpdate = true;
                        }
                        continue;
                    }

                    unchangedSleepMs = 5;
                        try
                        {
                            Interlocked.Exchange(ref workStageTick, Environment.TickCount);
                            Interlocked.Exchange(ref workStage, 3);
                            stream.Write(outPacket, 0, packetLen);
                            Interlocked.Exchange(ref workStage, 0);
                        lastSendTick = Environment.TickCount;
                        if (perfTimer != null)
                        {
                            diagFrames++; diagBytes += packetLen;
                            diagSendMs += perfTimer.ElapsedMilliseconds;
                            int diagElapsed = unchecked(Environment.TickCount - diagLastTick);
                            if (diagElapsed >= 10000)
                            {
                                Log(authTag + "Perf " + (diagFrames * 1000.0 / diagElapsed).ToString("F1") +
                                    " updates/s; " + (diagBytes / 1024.0 / 1024.0 * 1000.0 / diagElapsed).ToString("F2") +
                                    " MiB/s; capture=" + (diagCaptureMs / (double)Math.Max(1, diagFrames)).ToString("F1") +
                                    "ms; compare+encode=" + (diagEncodeMs / (double)Math.Max(1, diagFrames)).ToString("F1") +
                                    "ms; write=" + (diagSendMs / (double)Math.Max(1, diagFrames)).ToString("F1") + "ms");
                                diagLastTick = Environment.TickCount;
                                diagFrames = diagBytes = diagCaptureMs = diagEncodeMs = diagSendMs = 0;
                            }
                        }
                    }
                      catch
                      {
                          Interlocked.Exchange(ref workStage, 0);
                          break;
                      }
                  }
                  // Release modifier keys from the thread attached to the active
                // desktop, rather than the socket reader's original desktop.
                if (Interlocked.CompareExchange(ref inputAvailable, 0, 0) != 0)
                {
                    ReleaseKey(0x10);
                    ReleaseKey(0x11);
                    ReleaseKey(0x12);
                    ReleaseKey(0x5B);
                    ReleaseKey(0x5C);
                }
            }
        }

        private struct DirtyBox
        {
            public int X1, Y1, X2, Y2;
        }

        private static int EncodeHybrid2DFrame(
            IntPtr dibPtr,
            byte[] prevFrame,
            bool incremental,
            int w,
            int h,
            bool use16Bit,
            bool swapRedBlue,
            bool useTightJpeg,
            ImageCodecInfo jpegCodec,
            long jpegQuality,
            MemoryStream jpegMs,
            bool useRre,
            ref byte[] packet)
        {
            int stride = w * 4;
            int dstPixBytes = use16Bit ? 2 : 4;
            int maxNeeded = 4096 + (h * w * dstPixBytes);
            if (packet == null || packet.Length < maxNeeded)
                packet = new byte[maxNeeded];

            byte* pCur = (byte*)dibPtr.ToPointer();
            List<DirtyBox> boxes = new List<DirtyBox>();

            fixed (byte* pPrevBase = prevFrame)
            {
                if (!incremental)
                {
                    Buffer.MemoryCopy(pCur, pPrevBase, prevFrame.Length, prevFrame.Length);
                    boxes.Add(new DirtyBox { X1 = 0, Y1 = 0, X2 = w - 1, Y2 = h - 1 });
                }
                else
                {
                    // Tile change map: avoid merging disjoint windows/regions into
                    // giant full-width rectangles. Each tile contains 64x32 pixels;
                    // compare native BGRA bytes and refresh previous-frame storage
                    // only for changed tiles. A run of adjacent dirty tiles makes
                    // one rectangle; same-column runs stack vertically.
                    const int tileW = 64, tileH = 32;
                    int cols = (w + tileW - 1) / tileW;
                    int rows = (h + tileH - 1) / tileH;
                    int[] priorRuns = new int[cols];
                    for (int k = 0; k < cols; k++) priorRuns[k] = -1;
                    for (int ty = 0; ty < rows; ty++)
                    {
                        int[] currentRuns = new int[cols];
                        for (int k = 0; k < cols; k++) currentRuns[k] = -1;
                        int y0 = ty * tileH, bh = Math.Min(tileH, h - y0);
                        int tx = 0;
                        while (tx < cols)
                        {
                            if (!TileChangedAndCopy(pCur, pPrevBase, stride, tx * tileW, y0,
                                    Math.Min(tileW, w - tx * tileW), bh)) { tx++; continue; }
                            int begin = tx++;
                            while (tx < cols && TileChangedAndCopy(pCur, pPrevBase, stride,
                                    tx * tileW, y0, Math.Min(tileW, w - tx * tileW), bh)) tx++;
                            int endCol = tx;
                            int oldIndex = priorRuns[begin];
                            bool extend = oldIndex >= 0 && boxes[oldIndex].X1 == begin * tileW &&
                                boxes[oldIndex].X2 == Math.Min(w, endCol * tileW) - 1 &&
                                boxes[oldIndex].Y2 == y0 - 1;
                            int index;
                            if (extend)
                            {
                                index = oldIndex;
                                DirtyBox box = boxes[index];
                                box.Y2 = y0 + bh - 1;
                                boxes[index] = box;
                            }
                            else
                            {
                                index = boxes.Count;
                                boxes.Add(new DirtyBox { X1 = begin * tileW, Y1 = y0,
                                    X2 = Math.Min(w, endCol * tileW) - 1, Y2 = y0 + bh - 1 });
                            }
                            currentRuns[begin] = index;
                        }
                        priorRuns = currentRuns;
                    }
                    // Cap rectangle overhead on noisy/high-motion screens. All
                    // dirty pixels remain covered by the fallback bounding box.
                    if (boxes.Count > 128)
                    {
                        int x1 = w, y1 = h, x2 = 0, y2 = 0;
                        foreach (DirtyBox box in boxes)
                        {
                            x1 = Math.Min(x1, box.X1); y1 = Math.Min(y1, box.Y1);
                            x2 = Math.Max(x2, box.X2); y2 = Math.Max(y2, box.Y2);
                        }
                        boxes.Clear();
                        boxes.Add(new DirtyBox { X1 = x1, Y1 = y1, X2 = x2, Y2 = y2 });
                    }
                }

                if (boxes.Count == 0) return 0;

                int pos = 4;
                for (int i = 0; i < boxes.Count; i++)
                {
                    DirtyBox b = boxes[i];
                    int bw = b.X2 - b.X1 + 1;
                    int bh = b.Y2 - b.Y1 + 1;
                    int area = bw * bh;
                    // RRE is lossless and extremely compact for flat desktop
                    // fills and the secure-desktop unavailable screen.
                    if (useRre && use16Bit && area >= 128)
                    {
                        ushort flatColor;
                        if (TryGetSolid565(pCur, stride, b.X1, b.Y1, bw, bh, out flatColor))
                        {
                            WriteRectHeader(packet, ref pos, b.X1, b.Y1, bw, bh, 2u);
                            packet[pos++] = 0; packet[pos++] = 0;
                            packet[pos++] = 0; packet[pos++] = 0; // zero subrects
                            packet[pos++] = (byte)flatColor;
                            packet[pos++] = (byte)(flatColor >> 8);
                            continue;
                        }
                    }

                    if (useTightJpeg && area >= 24000 && bw >= 16 && bh >= 16)
                    {
                        byte[] jpgBytes = EncodeSubRectJpeg(dibPtr, stride, b.X1, b.Y1, bw, bh, jpegCodec, jpegQuality, jpegMs);
                        if (jpgBytes != null && jpgBytes.Length > 0)
                        {
                            WriteRectHeader(packet, ref pos, b.X1, b.Y1, bw, bh, 7u);
                            packet[pos++] = 0x90;
                            WriteCompactLength(packet, ref pos, jpgBytes.Length);
                            Buffer.BlockCopy(jpgBytes, 0, packet, pos, jpgBytes.Length);
                            pos += jpgBytes.Length;
                            continue;
                        }
                    }

                    WriteRectHeader(packet, ref pos, b.X1, b.Y1, bw, bh, 0u);
                    EncodeSubRectRaw(pCur, stride, b.X1, b.Y1, bw, bh, use16Bit, swapRedBlue, packet, ref pos);
                }

                packet[0] = 0;
                packet[1] = 0;
                packet[2] = (byte)((boxes.Count >> 8) & 0xFF);
                packet[3] = (byte)(boxes.Count & 0xFF);
                return pos;
            }
        }

        private static bool TryGetSolid565(byte* src, int stride, int x, int y,
            int w, int h, out ushort color)
        {
            byte* p = src + y * stride + x * 4;
            color = (ushort)(((p[2] & 0xF8) << 8) | ((p[1] & 0xFC) << 3) | (p[0] >> 3));
            // Check all pixels: never replace a textured area by a flat color.
            for (int row = 0; row < h; row++)
            {
                byte* r = src + (y + row) * stride + x * 4;
                for (int col = 0; col < w; col++, r += 4)
                {
                    ushort c = (ushort)(((r[2] & 0xF8) << 8) | ((r[1] & 0xFC) << 3) | (r[0] >> 3));
                    if (c != color) return false;
                }
            }
            return true;
        }

        private static bool TileChangedAndCopy(byte* cur, byte* prev, int stride,
            int x, int y, int w, int h)
        {
            int rowBytes = w * 4;
            bool changed = false;
            // Detect first, then copy the entire tile only if something moved.
            // This avoids touching the previous-frame cache for static areas.
            for (int r = 0; r < h && !changed; r++)
            {
                byte* a = cur + (y + r) * stride + x * 4;
                byte* b = prev + (y + r) * stride + x * 4;
                int i = 0;
                for (; i + 8 <= rowBytes; i += 8)
                    if (*(ulong*)(a + i) != *(ulong*)(b + i)) { changed = true; break; }
                for (; !changed && i < rowBytes; i++)
                    if (a[i] != b[i]) { changed = true; break; }
            }
            if (!changed) return false;
            for (int r = 0; r < h; r++)
            {
                byte* a = cur + (y + r) * stride + x * 4;
                byte* b = prev + (y + r) * stride + x * 4;
                Buffer.MemoryCopy(a, b, rowBytes, rowBytes);
            }
            return true;
        }

        private static bool FindRowDiffBoundsAndCopy(byte* curRow, byte* prevRow, int widthPixels, out int minX, out int maxX)
        {
            minX = widthPixels;
            maxX = -1;

            int qwords = widthPixels >> 1;
            ulong* c64 = (ulong*)curRow;
            ulong* p64 = (ulong*)prevRow;

            int firstDiffQ = -1;
            int lastDiffQ = -1;
            for (int q = 0; q < qwords; q++)
            {
                if (c64[q] != p64[q])
                {
                    if (firstDiffQ < 0) firstDiffQ = q;
                    lastDiffQ = q;
                    p64[q] = c64[q];
                }
            }

            if (firstDiffQ >= 0)
            {
                minX = firstDiffQ * 2;
                maxX = Math.Min(widthPixels - 1, lastDiffQ * 2 + 1);
            }

            if ((widthPixels & 1) != 0)
            {
                int lastPx = widthPixels - 1;
                uint* c32 = (uint*)curRow;
                uint* p32 = (uint*)prevRow;
                if (c32[lastPx] != p32[lastPx])
                {
                    p32[lastPx] = c32[lastPx];
                    if (lastPx < minX) minX = lastPx;
                    if (lastPx > maxX) maxX = lastPx;
                }
            }

            return maxX >= 0;
        }

        private static byte[] EncodeSubRectJpeg(
            IntPtr dibPtr,
            int stride,
            int x,
            int y,
            int w,
            int h,
            ImageCodecInfo codec,
            long quality,
            MemoryStream ms)
        {
            try
            {
                IntPtr subScan0 = new IntPtr(dibPtr.ToInt64() + (y * stride) + (x * 4));
                using (Bitmap bmp = new Bitmap(w, h, stride, PixelFormat.Format32bppRgb, subScan0))
                using (EncoderParameters ep = new EncoderParameters(1))
                {
                    ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
                    ms.SetLength(0);
                    bmp.Save(ms, codec, ep);
                    return ms.ToArray();
                }
            }
            catch
            {
                return null;
            }
        }

        private static void WriteCompactLength(byte[] buf, ref int pos, int len)
        {
            buf[pos] = (byte)(len & 0x7F);
            if (len > 0x7F)
            {
                buf[pos] |= 0x80;
                pos++;
                buf[pos] = (byte)((len >> 7) & 0x7F);
                if (len > 0x3FFF)
                {
                    buf[pos] |= 0x80;
                    pos++;
                    buf[pos] = (byte)((len >> 14) & 0xFF);
                }
            }
            pos++;
        }

        private static void EncodeSubRectRaw(
            byte* pCur,
            int stride,
            int x,
            int y,
            int w,
            int h,
            bool use16Bit,
            bool swapRedBlue,
            byte[] dst,
            ref int dstPos)
        {
            int endY = y + h;
            if (use16Bit)
            {
                for (int row = y; row < endY; row++)
                {
                    byte* s = pCur + (row * stride) + (x * 4);
                    byte* sEnd = s + (w * 4);
                    while (s < sEnd)
                    {
                        int b = s[0];
                        int g = s[1];
                        int r = s[2];
                        s += 4;
                        int p16 = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3);
                        dst[dstPos++] = (byte)(p16 & 0xFF);
                        dst[dstPos++] = (byte)((p16 >> 8) & 0xFF);
                    }
                }
            }
            else if (swapRedBlue)
            {
                for (int row = y; row < endY; row++)
                {
                    byte* s = pCur + (row * stride) + (x * 4);
                    byte* sEnd = s + (w * 4);
                    while (s < sEnd)
                    {
                        dst[dstPos++] = s[2];
                        dst[dstPos++] = s[1];
                        dst[dstPos++] = s[0];
                        dst[dstPos++] = 255;
                        s += 4;
                    }
                }
            }
            else
            {
                int rowBytes = w * 4;
                for (int row = y; row < endY; row++)
                {
                    Marshal.Copy(new IntPtr(pCur + (row * stride) + (x * 4)), dst, dstPos, rowBytes);
                    dstPos += rowBytes;
                }
            }
        }

        private static void WriteRectHeader(byte[] buf, ref int pos, int x, int y, int w, int h, uint enc)
        {
            buf[pos++] = (byte)((x >> 8) & 0xFF);
            buf[pos++] = (byte)(x & 0xFF);
            buf[pos++] = (byte)((y >> 8) & 0xFF);
            buf[pos++] = (byte)(y & 0xFF);
            buf[pos++] = (byte)((w >> 8) & 0xFF);
            buf[pos++] = (byte)(w & 0xFF);
            buf[pos++] = (byte)((h >> 8) & 0xFF);
            buf[pos++] = (byte)(h & 0xFF);
            buf[pos++] = (byte)((enc >> 24) & 0xFF);
            buf[pos++] = (byte)((enc >> 16) & 0xFF);
            buf[pos++] = (byte)((enc >> 8) & 0xFF);
            buf[pos++] = (byte)(enc & 0xFF);
        }

        private static void InjectPointer(int x, int y, int mask, ref int prevMask, int screenW, int screenH)
        {
            if (screenW <= 1) screenW = 2;
            if (screenH <= 1) screenH = 2;
            if (x < 0) x = 0; else if (x >= screenW) x = screenW - 1;
            if (y < 0) y = 0; else if (y >= screenH) y = screenH - 1;

            int absX = (int)Math.Round((x * 65535.0) / (screenW - 1));
            int absY = (int)Math.Round((y * 65535.0) / (screenH - 1));

            INPUT[] inputs = new INPUT[8];
            int count = 0;

            inputs[count].type = INPUT_MOUSE;
            inputs[count].u.mi.dx = absX;
            inputs[count].u.mi.dy = absY;
            inputs[count].u.mi.mouseData = 0;
            inputs[count].u.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
            inputs[count].u.mi.time = 0;
            inputs[count].u.mi.dwExtraInfo = IntPtr.Zero;
            count++;

            int prev = prevMask;
            if ((mask & 1) != (prev & 1))
            {
                inputs[count].type = INPUT_MOUSE;
                inputs[count].u.mi.dx = absX;
                inputs[count].u.mi.dy = absY;
                inputs[count].u.mi.dwFlags = ((mask & 1) != 0) ? (MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE) : (MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE);
                count++;
            }
            if ((mask & 2) != (prev & 2))
            {
                inputs[count].type = INPUT_MOUSE;
                inputs[count].u.mi.dx = absX;
                inputs[count].u.mi.dy = absY;
                inputs[count].u.mi.dwFlags = ((mask & 2) != 0) ? (MOUSEEVENTF_MIDDLEDOWN | MOUSEEVENTF_ABSOLUTE) : (MOUSEEVENTF_MIDDLEUP | MOUSEEVENTF_ABSOLUTE);
                count++;
            }
            if ((mask & 4) != (prev & 4))
            {
                inputs[count].type = INPUT_MOUSE;
                inputs[count].u.mi.dx = absX;
                inputs[count].u.mi.dy = absY;
                inputs[count].u.mi.dwFlags = ((mask & 4) != 0) ? (MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_ABSOLUTE) : (MOUSEEVENTF_RIGHTUP | MOUSEEVENTF_ABSOLUTE);
                count++;
            }
            if ((mask & 8) != 0)
            {
                inputs[count].type = INPUT_MOUSE;
                inputs[count].u.mi.dx = absX;
                inputs[count].u.mi.dy = absY;
                inputs[count].u.mi.dwFlags = MOUSEEVENTF_WHEEL | MOUSEEVENTF_ABSOLUTE;
                inputs[count].u.mi.mouseData = 120;
                count++;
            }
            if ((mask & 32) != 0)
        {
            inputs[count].type = INPUT_MOUSE;
            inputs[count].u.mi.dwFlags = MOUSEEVENTF_HWHEEL;
            inputs[count].u.mi.mouseData = -120;
            count++;
        }
        if ((mask & 64) != 0)
        {
            inputs[count].type = INPUT_MOUSE;
            inputs[count].u.mi.dwFlags = MOUSEEVENTF_HWHEEL;
            inputs[count].u.mi.mouseData = 120;
            count++;
        }
        if ((mask & 16) != 0)
            {
                inputs[count].type = INPUT_MOUSE;
                inputs[count].u.mi.dx = absX;
                inputs[count].u.mi.dy = absY;
                inputs[count].u.mi.dwFlags = MOUSEEVENTF_WHEEL | MOUSEEVENTF_ABSOLUTE;
                inputs[count].u.mi.mouseData = -120;
                count++;
            }

            prevMask = mask & 7;
            if (count > 0)
                SendInput((uint)count, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        private static void ReleaseKey(byte vk)
        {
            INPUT[] inputs = new INPUT[1];
            inputs[0].type = INPUT_KEYBOARD;
            inputs[0].u.ki.wVk = vk;
            inputs[0].u.ki.wScan = 0;
            inputs[0].u.ki.dwFlags = KEYEVENTF_KEYUP;
            inputs[0].u.ki.time = 0;
            inputs[0].u.ki.dwExtraInfo = IntPtr.Zero;
            SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        private static INPUT MakeKeyInput(ushort wVk, ushort wScan, uint dwFlags)
        {
            INPUT inp = new INPUT();
            inp.type = INPUT_KEYBOARD;
            inp.u.ki.wVk = wVk;
            inp.u.ki.wScan = wScan;
            inp.u.ki.dwFlags = dwFlags;
            inp.u.ki.time = 0;
            inp.u.ki.dwExtraInfo = IntPtr.Zero;
            return inp;
        }

        private static void InjectKey(uint keysym, bool down)
        {
            if (keysym == 0xFFFFFF01u)
            {
                if (down)
                {
                    try { Process.Start("taskmgr.exe"); } catch { }
                }
                return;
            }

            if (keysym == 0xFFFFFF02u)
            {
                if (down)
                {
                    ReleaseKey(0x10);
                    ReleaseKey(0x11);
                    ReleaseKey(0x12);
                    ReleaseKey(0x5B);
                    ReleaseKey(0x5C);
                }
                return;
            }

  // X11 Unicode keysym: 0x01000000 | Unicode scalar. Inject the actual
  // character rather than guessing Shift/Ctrl/AltGr from the host layout.
  if ((keysym & 0xFF000000u) == 0x01000000u)
  {
      uint codepoint = keysym & 0x00FFFFFFu;
      if (codepoint >= 0x20u && codepoint <= 0x10FFFFu &&
          !(codepoint >= 0xD800u && codepoint <= 0xDFFFu))
      {
          string chars = char.ConvertFromUtf32((int)codepoint);
          INPUT[] unicodeInputs = new INPUT[chars.Length];
          for (int i = 0; i < chars.Length; i++)
              unicodeInputs[i] = MakeKeyInput(0, chars[i], KEYEVENTF_UNICODE |
                  (down ? 0u : KEYEVENTF_KEYUP));
          SendInput((uint)unicodeInputs.Length, unicodeInputs, Marshal.SizeOf(typeof(INPUT)));
      }
      return;
  }
  byte vk = KeysymToVirtualKey(keysym);
  if (vk != 0)
{
    uint flags = (down ? 0u : KEYEVENTF_KEYUP) | (IsExtendedVirtualKey(vk) ? KEYEVENTF_EXTENDEDKEY : 0u);
    INPUT[] inputs = new INPUT[1];
    inputs[0] = MakeKeyInput(vk, 0, flags);
    SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
    return;
}

            if (keysym >= 0x20 && keysym <= 0xFFFF && keysym < 0xFF00)
            {
                short scanRes = VkKeyScan((char)keysym);
                if (scanRes != -1)
                {
                    byte mappedVk = (byte)(scanRes & 0xFF);
                    byte shiftState = (byte)((scanRes >> 8) & 0xFF);
                    bool needShift = (shiftState & 1) != 0;

                    List<INPUT> seq = new List<INPUT>();
                    if (down && needShift)
                    {
                        seq.Add(MakeKeyInput(0x10, 0, 0));
                    }
                    seq.Add(MakeKeyInput(mappedVk, 0, down ? 0u : KEYEVENTF_KEYUP));
                    if (!down && needShift)
                    {
                        seq.Add(MakeKeyInput(0x10, 0, KEYEVENTF_KEYUP));
                    }

                    INPUT[] arr = seq.ToArray();
                    SendInput((uint)arr.Length, arr, Marshal.SizeOf(typeof(INPUT)));
                    return;
                }

                INPUT[] uni = new INPUT[1];
                uni[0] = MakeKeyInput(0, (ushort)keysym, KEYEVENTF_UNICODE | (down ? 0u : KEYEVENTF_KEYUP));
                SendInput(1, uni, Marshal.SizeOf(typeof(INPUT)));
            }
        }

        private static byte KeysymToVirtualKey(uint ks)
        {
            if (ks == 0xff08) return 0x08;
            if (ks == 0xff14) return 0x91; // ScrollLock
            if (ks == 0xff13) return 0x13; // Pause
            if (ks == 0xff61) return 0x2C; // PrintScreen
            if (ks == 0xff7f) return 0x90; // NumLock
            if (ks == 0xff67) return 0x5D; // Menu
            if (ks == 0xffeb) return 0x5B; // Left Windows
            if (ks == 0xffec) return 0x5C; // Right Windows
            if (ks == 0xffe5) return 0x14; // CapsLock
            if (ks >= 0xffb0 && ks <= 0xffb9) return (byte)(0x60 + ks - 0xffb0);
            if (ks == 0xffaa) return 0x6A;
            if (ks == 0xffab) return 0x6B;
            if (ks == 0xffad) return 0x6D;
            if (ks == 0xffaf) return 0x6F;
            if (ks == 0xffae) return 0x6E;
            if (ks == 0xff09) return 0x09;
            if (ks == 0xff0d) return 0x0D;
            if (ks == 0xff1b) return 0x1B;
            if (ks == 0xffff) return 0x2E;
            if (ks == 0xff50) return 0x24;
            if (ks == 0xff51) return 0x25;
            if (ks == 0xff52) return 0x26;
            if (ks == 0xff53) return 0x27;
            if (ks == 0xff54) return 0x28;
            if (ks == 0xff55) return 0x21;
            if (ks == 0xff56) return 0x22;
            if (ks == 0xff57) return 0x23;
            if (ks == 0xff63) return 0x2D;
            if (ks == 0xffe1 || ks == 0xffe2) return 0x10;
            if (ks == 0xffe3 || ks == 0xffe4) return 0x11;
            if (ks == 0xffe9 || ks == 0xffea) return 0x12;
            if (ks >= 0xffbe && ks <= 0xffd5) return (byte)(0x70 + (ks - 0xffbe));
            if (ks >= 'a' && ks <= 'z') return (byte)char.ToUpper((char)ks);
            if (ks >= 'A' && ks <= 'Z') return (byte)ks;
            if (ks >= '0' && ks <= '9') return (byte)ks;
            if (ks == ' ') return 0x20;
            return 0;
        }

        private static byte[] ComputeVncAuthResponse(byte[] challenge, string password)
        {
            byte[] key = new byte[8];
            for (int i = 0; i < 8 && i < password.Length; i++)
            {
                key[i] = ReverseBits((byte)password[i]);
            }
            byte[] outBytes = new byte[16];
            byte[] b0 = DesEncryptBlock8(challenge, 0, key);
            byte[] b1 = DesEncryptBlock8(challenge, 8, key);
            Buffer.BlockCopy(b0, 0, outBytes, 0, 8);
            Buffer.BlockCopy(b1, 0, outBytes, 8, 8);
            return outBytes;
        }

        private static byte ReverseBits(byte b)
        {
            byte r = 0;
            for (int i = 0; i < 8; i++)
            {
                r = (byte)((r << 1) | (b & 1));
                b >>= 1;
            }
            return r;
        }

        private static byte[] DesEncryptBlock8(byte[] src, int offset, byte[] key8)
        {
            using (DES des = DES.Create())
            {
                des.Mode = CipherMode.ECB;
                des.Padding = PaddingMode.None;
                using (ICryptoTransform enc = des.CreateEncryptor(key8, null))
                {
                    byte[] block = new byte[8];
                    Buffer.BlockCopy(src, offset, block, 0, 8);
                    return enc.TransformFinalBlock(block, 0, 8);
                }
            }
        }

        private static byte[] ToBigEndian32(uint v)
        {
            return new byte[]
            {
                (byte)((v >> 24) & 0xFF),
                (byte)((v >> 16) & 0xFF),
                (byte)((v >> 8) & 0xFF),
                (byte)(v & 0xFF)
            };
        }

        private static uint ReadU32BE(byte[] b, int off)
        {
            return (((uint)b[off] << 24) | ((uint)b[off + 1] << 16) | ((uint)b[off + 2] << 8) | (uint)b[off + 3]);
        }

        private static void WriteU16BE(Stream s, ushort v)
        {
            s.WriteByte((byte)((v >> 8) & 0xFF));
            s.WriteByte((byte)(v & 0xFF));
        }

        private static void WriteU32BE(Stream s, uint v)
        {
            s.WriteByte((byte)((v >> 24) & 0xFF));
            s.WriteByte((byte)((v >> 16) & 0xFF));
            s.WriteByte((byte)((v >> 8) & 0xFF));
            s.WriteByte((byte)(v & 0xFF));
        }

        // Desktop APIs: capture thread only. Windows security controls whether
        // the elevated process may open the Winlogon input desktop.
        private const uint DESKTOP_READOBJECTS = 0x0001;
        private const uint DESKTOP_CREATEWINDOW = 0x0002;
        private const uint DESKTOP_WRITEOBJECTS = 0x0080;
        private const int UOI_NAME = 2;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetThreadDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode,
            EntryPoint = "GetUserObjectInformationW")]
        private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex,
            StringBuilder pvInfo, uint nLength, out uint lpnLengthNeeded);

        [DllImport("user32.dll")]
        private static extern IntPtr GetThreadDesktop(uint dwThreadId);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        private const int SM_CXSCREEN = 0;
        private const int SM_CYSCREEN = 1;
        private const uint SRCCOPY = 0x00CC0020;
        private const uint BI_RGB = 0;
        private const uint DIB_RGB_COLORS = 0;

        private const int INPUT_MOUSE = 0;
        private const int INPUT_KEYBOARD = 1;
        private const uint MOUSEEVENTF_MOVE = 0x0001;
        private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        private const uint MOUSEEVENTF_LEFTUP = 0x0004;
        private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
        private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
        private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
        private const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
        private const uint MOUSEEVENTF_WHEEL = 0x0800;
        private const uint MOUSEEVENTF_HWHEEL = 0x01000;
        private const uint MOUSEEVENTF_ABSOLUTE = 0x8000;


        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFOHEADER
        {
            public uint biSize;
            public int biWidth;
            public int biHeight;
            public ushort biPlanes;
            public ushort biBitCount;
            public uint biCompression;
            public uint biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public uint biClrUsed;
            public uint biClrImportant;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFO
        {
            public BITMAPINFOHEADER bmiHeader;
            public uint bmiColors;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public int mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct INPUT_UNION
        {
            [FieldOffset(0)] public MOUSEINPUT mi;
            [FieldOffset(0)] public KEYBDINPUT ki;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INPUT
        {
            public int type;
            public INPUT_UNION u;
        }

        [DllImport("user32.dll")]
        private static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern short VkKeyScan(char ch);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr hObject);

        [DllImport("gdi32.dll")]
        private static extern bool BitBlt(IntPtr hdcDest, int nXDest, int nYDest, int nWidth, int nHeight,
            IntPtr hdcSrc, int nXSrc, int nYSrc, uint dwRop);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFO pbmi, uint iUsage,
            out IntPtr ppvBits, IntPtr hSection, uint dwOffset);
    }

    [DllImport("user32.dll")]
    private static extern bool SetProcessDPIAware();

    static string GetHtmlPage()
    {
        string html = @"<!DOCTYPE html>
<html lang=""en"">
<head>
<meta charset=""utf-8"">
<meta name=""viewport"" content=""width=device-width, initial-scale=1.0"">
<title>HTML5 VNC Client (HTTPS)</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #121212; color: #e0e0e0; font-family: system-ui, -apple-system, sans-serif; display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
  #toolbar { background: #1e1e1e; border-bottom: 1px solid #333; padding: 6px 12px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  body.bar-hidden #toolbar { display: none; }
  #restoreBar { display: none; position: fixed; top: 6px; left: 50%; transform: translateX(-50%); z-index: 999; }
  body.bar-hidden #restoreBar { display: flex; }
  #btnRestoreBar { background: rgba(30, 30, 30, 0.85); color: #e2e8f0; border: 1px solid #4a5568; border-radius: 999px; padding: 2px 5px; font-size: 12px; width: 23px; height: 23px; line-height: 16px; font-weight: 600; cursor: pointer; backdrop-filter: blur(4px); }
  #btnRestoreBar:hover { background: #2b6cb0; color: #fff; border-color: #63b3ed; }
  #toolbar input, #toolbar select { background: #2a2a2a; border: 1px solid #444; color: #fff; padding: 4px 8px; border-radius: 4px; font-size: 13px; }
  #toolbar input { width: 130px; }
  #toolbar button { background: #2b6cb0; color: #fff; border: none; padding: 5px 11px; border-radius: 4px; cursor: pointer; font-weight: 600; font-size: 13px; }
  #toolbar button:hover { background: #3182ce; }
  #toolbar button.sec { background: #3a3a3a; }
  #toolbar button.sec:hover { background: #4a4a4a; }
  #toolbar button.active { background: #2f855a; }
  #fps { font-family: monospace; font-size: 13px; color: #68d391; min-width: 68px; }
  #status { display: none; } /* Hide transient toolbar messages to prevent VNC viewport resizing. */
  #mainArea { flex: 1; display: flex; overflow: hidden; position: relative; }
  #viewport { flex: 1; overflow: auto; display: flex; justify-content: center; align-items: center; background: #0a0a0a; }
  canvas { background: #000; cursor: crosshair; outline: none; }
  canvas.fit { max-width: 100%; max-height: 100%; object-fit: contain; }
  #fileDrawer { width: 340px; background: #1b1b1b; border-left: 1px solid #333; display: none; flex-direction: column; padding: 10px; gap: 8px; }
  #fileDrawer.open { display: flex; }
  #dropZone { border: 2px dashed #4a5568; border-radius: 6px; padding: 12px 10px; text-align: center; font-size: 13px; color: #cbd5e0; cursor: pointer; background: #222; }
  #dropZone.drag { border-color: #63b3ed; background: #2a3648; }
  #fileStatus { font-size: 12px; color: #90cdf4; min-height: 16px; }
  #fileList { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 4px; align-content: stretch; }
  .fItem { background: #242424; border: 1px solid #333; border-radius: 4px; padding: 5px 8px; display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; min-height: 0; height: auto; flex: 0 0 auto; }
  .fMeta { flex: 1; min-width: 0; overflow: hidden; }
  .fName { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; color: #f0f0f0; }
  .fSub { display: block; color: #9a9a9a; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .fBtn { background: #2f855a; color: #fff; border: none; border-radius: 3px; padding: 4px 8px; cursor: pointer; font-size: 11px; font-weight: 600; flex: 0 0 auto; }
  .fBtn:hover { background: #38a169; }
    #settingsWrap { position: relative; }
    #settingsPanel { display: none; position: absolute; top: calc(100% + 7px); right: 0; z-index: 1200; width: 275px; max-width: calc(100vw - 24px); padding: 14px; border: 1px solid #555; border-radius: 7px; background: #242424; color: #eee; box-shadow: 0 8px 25px #0009; }
    #settingsPanel.open { display: block; }
    #settingsPanel label { display: flex; align-items: center; gap: 9px; margin: 10px 0; font-size: 13px; cursor: pointer; }
    #settingsPanel input[type=checkbox] { width: auto; accent-color: #68d391; }
    #settingsPanel select { width: 100%; margin-top: 5px; }
    #settingsPanel .settingsHelp { color: #bbb; font-size: 11px; line-height: 1.4; margin-top: 6px; }
    #settingsPanel strong { font-size: 14px; }
    #settingsPanel .settingsSection { border-bottom: 1px solid #484848; padding-bottom: 10px; margin-bottom: 12px; }
    #settingsPanel .settingsSection label { display: block; margin: 10px 0 4px; }
    #settingsPanel .settingsRow { margin-top: 8px; }
    #settingsPanel .settingsRow button { width: 100%; text-align: left; }
    #settingsPanel #mode { width: 100%; max-width: 100%; }
    #settingsPanel { max-height: min(75vh, 540px); overflow-y: auto; }
    #toolbar { gap: 6px; padding: 5px 8px; }
    #toolbar button { padding: 5px 8px; }
    #toolbar input[type=password] { width: 112px; }
    #toolbar input[type=checkbox] { width: 15px; height: 15px; padding: 0; margin: 0; flex: 0 0 15px; accent-color: #68d391; }
    #loginForm { gap: 5px; }
    #rememberPwdLabel { display: inline-flex; align-items: center; gap: 4px; margin-left: 0; cursor: pointer; line-height: 1.05; }
    #status { min-width: 80px; }
  </style>
</head>
<body>
<div id=""restoreBar"">
  <button id=""btnRestoreBar"" type=""button"" title=""Show toolbar"" aria-label=""Show toolbar"">&#9776;</button>
</div>
<div id=""toolbar"">
  <strong>WebVNC</strong>
  <form id=""loginForm"" autocomplete=""on"" style=""display:inline-flex;align-items:center;gap:6px;margin:0"">
    <input type=""text"" name=""username"" autocomplete=""username"" value=""webvnc"" tabindex=""-1"" aria-label=""Username"" style=""position:absolute;width:1px;height:1px;opacity:0;pointer-events:none"">
    <input type=""password"" id=""pwd"" name=""password"" autocomplete=""current-password"" placeholder=""Password"">
    <button id=""btnConnect"" type=""submit"">Connect</button>
  </form>
  <label id=""rememberPwdLabel"" style=""font-size:12px"" title=""Stores password unencrypted in this browser profile""><input type=""checkbox"" id=""rememberPwd""><span>Remember<br>password</span></label>


  <button id=""btnFullscreen"" class=""sec"" title=""Hide toolbar and enter fullscreen"">Fullscreen</button>

  <button id=""btnSendClip"" class=""sec"" disabled title=""Send browser clipboard text or image to PC"">Send Clip to PC</button>
  <button id=""btnGetClip"" class=""sec"" disabled title=""Pull PC clipboard text or image to browser"">Get PC Clip</button>
    <button id=""btnFiles"" class=""sec"">Files</button>
    <button id=""btnVideo"" class=""sec"" type=""button"">Video Player</button>
    <div id=""settingsWrap"">
      <button id=""btnSettings"" class=""sec"" type=""button"" aria-expanded=""false"" aria-controls=""settingsPanel"">&#9881; Settings</button>
      <div id=""settingsPanel"" role=""group"" aria-label=""Connection settings"">
        <div class=""settingsSection"">
          <strong>Display &amp; controls</strong>
          <label for=""mode"">Video compression / encoding</label>
          <select id=""mode"" title=""16-bit Raw + CopyRect"">
    <option value=""raw16"" selected>16-bit Raw + CopyRect</option>
  </select>
          <div class=""settingsRow""><button id=""btnScale"" class=""sec"">Scale: Fit</button></div>
          <div class=""settingsRow""><button id=""btnCad"" class=""sec"" disabled>Ctrl+Alt+Del</button></div>
          <div class=""settingsRow""><button id=""btnAutoClip"" class=""sec active"" title=""Automatically watch and sync text clipboard (images via buttons or paste)"">Auto Clip: ON</button></div>
        </div>
        <strong>Connection settings</strong>
        <label><input type=""checkbox"" id=""settingWatchdog""> Connection watchdog</label>
        <div class=""settingsHelp"">When enabled, request a screen refresh after inactivity. Connection health is monitored separately.</div>
        <label for=""settingTimeout"">Watchdog timeout</label>
        <select id=""settingTimeout"">
          <option value=""8000"">8 seconds</option>
          <option value=""15000"">15 seconds</option>
          <option value=""30000"">30 seconds</option>
          <option value=""60000"">60 seconds</option>
          <option value=""120000"">120 seconds</option>
        </select>
        <label><input type=""checkbox"" id=""settingReconnect""> Automatic reconnection</label>
        <label for=""settingMaxFps"">Max browser update rate (both VNC modes)</label>
        <select id=""settingMaxFps""><option value=""15"">15 FPS</option><option value=""30"">30 FPS</option><option value=""45"">45 FPS</option><option value=""60"">60 FPS</option></select>
        <label><input type=""checkbox"" id=""settingPerf""> Performance diagnostics (FPS, bandwidth, decoding)</label>
        <div class=""settingsHelp"">Changes apply immediately and are saved in this browser.</div>
        <div style=""margin-top:14px;color:#888;font-size:10px;text-align:center""> Web-VNC-Proxy-All-In-One </div>
      </div>
    </div>
  <span id=""fps"">0 FPS</span>
  <span id=""status"">Disconnected</span>
</div>
<div id=""mainArea"">
  <div id=""viewport"">
    <canvas id=""screen"" tabindex=""0""></canvas>
  </div>
  <div id=""fileDrawer"">
    <div style=""display:flex;justify-content:space-between;align-items:center;"">
      <strong>SharedFiles Transfer</strong>
        <div style=""display:flex;align-items:center;gap:5px"">
          <button id=""btnRefreshFiles"" class=""sec"" style=""padding:3px 8px;font-size:12px;"">Refresh</button>
          <button id=""btnCloseFiles"" type=""button"" class=""sec"" aria-label=""Close file transfer panel"" title=""Close file transfer panel"" style=""padding:3px 9px;font-size:16px;cursor:pointer;background:#444;color:white;border:1px solid #666;border-radius:4px"">&times;</button>
        </div>
    </div>
    <div id=""dropZone"">Drop files here or click to send to PC<input type=""file"" id=""fileInput"" multiple style=""display:none;""></div>
    <div id=""fileStatus""></div>
      <div id=""fileList""></div>
      <button id=""btnManager"" class=""sec"" type=""button"" style=""padding:7px;cursor:pointer;background:#334155;color:white;border:1px solid #64748b;border-radius:4px"">Advanced download / upload tool</button>
      <section id=""managerPanel"" style=""display:none;flex-direction:column;gap:7px;min-height:0;flex:1"">
        <div style=""display:flex;gap:5px;align-items:center"">
          <button id=""managerDrives"" type=""button"">Drives</button>
          <button id=""managerUp"" type=""button"">Up</button>
          <button id=""managerRefresh"" type=""button"">Refresh</button>
        </div>
        <div id=""managerPath"" style=""font-size:11px;overflow-wrap:anywhere;color:#9bd1ff""></div>
        <input id=""managerFilter"" type=""search"" placeholder=""Filter files / folders"" style=""width:100%;padding:6px"">
        <div id=""managerItems"" style=""flex:1;overflow:auto;min-height:100px;font-size:12px""></div>
        <div id=""managerStatus"" style=""font-size:12px;color:#9bd1ff"" aria-live=""polite""></div>
        <button id=""managerDownloadSelected"" type=""button"">Download selected files</button>
        <button id=""managerUploadButton"" type=""button"">Upload to this folder</button>
        <input id=""managerUploadInput"" type=""file"" multiple style=""display:none"">
      </section>
  </div>
</div>

<script>
(() => {
  const canvas = document.getElementById('screen');
  const ctx = canvas.getContext('2d', { alpha: false });
  const statusEl = document.getElementById('status');
  const fpsEl = document.getElementById('fps');
  const pwdEl = document.getElementById('pwd');
  pwdEl.focus();
  const rememberPwdEl = document.getElementById('rememberPwd');
  const rememberedPwdKey = 'webvnc.rememberPassword.v1';
  try {
    const remembered = localStorage.getItem(rememberedPwdKey);
    if (remembered !== null) {
      rememberPwdEl.checked = true;
      pwdEl.value = remembered;
    }
  } catch (e) { /* Storage may be disabled by the browser. */ }
  function saveRememberedPassword() {
    try {
      if (rememberPwdEl.checked) localStorage.setItem(rememberedPwdKey, pwdEl.value);
      else localStorage.removeItem(rememberedPwdKey);
    } catch (e) { /* Private browsing or storage restrictions. */ }
  }
  rememberPwdEl.addEventListener('change', saveRememberedPassword);
  pwdEl.addEventListener('input', () => {
    if (rememberPwdEl.checked) saveRememberedPassword();
  });
  const modeEl = document.getElementById('mode');
  const btnConnect = document.getElementById('btnConnect');
  const btnCad = document.getElementById('btnCad');
  const btnScale = document.getElementById('btnScale');
  const btnFullscreen = document.getElementById('btnFullscreen');
  const btnRestoreBar = document.getElementById('btnRestoreBar');
  const btnAutoClip = document.getElementById('btnAutoClip');
  const btnSendClip = document.getElementById('btnSendClip');
  const btnGetClip = document.getElementById('btnGetClip');
  const btnFiles = document.getElementById('btnFiles');
  const btnSettings = document.getElementById('btnSettings');
  const settingsPanel = document.getElementById('settingsPanel');
  const settingWatchdog = document.getElementById('settingWatchdog');
  const settingTimeout = document.getElementById('settingTimeout');
  const settingReconnect = document.getElementById('settingReconnect');
  const settingMaxFps = document.getElementById('settingMaxFps');
  const settingPerf = document.getElementById('settingPerf');
  const settingsKey = 'webvnc.connectionSettings.v2';
  let watchdogEnabled = true;
  let watchdogTimeoutMs = 8000;
  let autoReconnectEnabled = true;
  let browserMaxFps = 60;
  let browserPerfEnabled = false;
  try {
    const saved = JSON.parse(localStorage.getItem(settingsKey) || '{}');
    watchdogEnabled = saved.watchdog !== false;
    if ([8000,15000,30000,60000,120000].includes(saved.timeout)) watchdogTimeoutMs = saved.timeout;
    autoReconnectEnabled = saved.reconnect !== false;
    if ([15,30,45,60].includes(saved.maxFps)) browserMaxFps = saved.maxFps;
    browserPerfEnabled = saved.perf === true;
  } catch (e) { console.warn('WebVNC settings not available:', e); }
  settingWatchdog.checked = watchdogEnabled;
  settingTimeout.value = String(watchdogTimeoutMs);
  settingReconnect.checked = autoReconnectEnabled;
  settingMaxFps.value = String(browserMaxFps);
  settingPerf.checked = browserPerfEnabled;
  settingTimeout.disabled = !watchdogEnabled;
  function saveConnectionSettings() {
    try { localStorage.setItem(settingsKey, JSON.stringify({
      watchdog: watchdogEnabled, timeout: watchdogTimeoutMs, reconnect: autoReconnectEnabled,
      maxFps: browserMaxFps, perf: browserPerfEnabled
    })); } catch (e) { console.warn('WebVNC could not save settings:', e); }
  }
  function closeSettings() {
    settingsPanel.classList.remove('open');
    btnSettings.setAttribute('aria-expanded', 'false');
  }
  btnSettings.addEventListener('click', () => {
    const open = !settingsPanel.classList.contains('open');
    settingsPanel.classList.toggle('open', open);
    btnSettings.setAttribute('aria-expanded', String(open));
  });
  document.addEventListener('pointerdown', e => {
    if (!document.getElementById('settingsWrap').contains(e.target)) closeSettings();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeSettings(); });
  settingWatchdog.addEventListener('change', () => {
    watchdogEnabled = settingWatchdog.checked;
    settingTimeout.disabled = !watchdogEnabled;
    saveConnectionSettings();
    if (watchdogEnabled) { lastDataMs = Date.now(); armStallWatchdog(); }
    else if (watchdogTimer) { clearInterval(watchdogTimer); watchdogTimer = null; }
  });
  settingTimeout.addEventListener('change', () => {
    const n = Number(settingTimeout.value);
    if (![8000,15000,30000,60000,120000].includes(n)) return;
    watchdogTimeoutMs = n;
    lastDataMs = Date.now();
    saveConnectionSettings();
  });
  settingReconnect.addEventListener('change', () => {
    autoReconnectEnabled = settingReconnect.checked;
    saveConnectionSettings();
    if (!autoReconnectEnabled && reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
      btnConnect.textContent = 'Connect';
      statusEl.textContent = 'Disconnected (auto reconnect OFF)';
    }
  });
  settingMaxFps.addEventListener('change', () => {
    browserMaxFps = Number(settingMaxFps.value);
    saveConnectionSettings();
  });
  settingPerf.addEventListener('change', () => {
    browserPerfEnabled = settingPerf.checked;
    saveConnectionSettings();
  });
  const fileDrawer = document.getElementById('fileDrawer');
  const dropZone = document.getElementById('dropZone');
  const fileInput = document.getElementById('fileInput');
  const fileStatus = document.getElementById('fileStatus');
  const fileList = document.getElementById('fileList');
  const btnRefreshFiles = document.getElementById('btnRefreshFiles');

  let fitMode = true;
  let autoClipEnabled = true;
  let lastSentClipSig = '';
    let hostClipboardWriteUntil = 0;
  let pendingIncomingPng = null;
  let sendingClip = false;

    // Advanced host file manager, independent from the quick Downloads drop box.
    const managerPanel = document.getElementById('managerPanel');
    const managerItems = document.getElementById('managerItems');
    const managerStatus = document.getElementById('managerStatus');
    const managerPathEl = document.getElementById('managerPath');
    const managerFilter = document.getElementById('managerFilter');
    const managerUploadInput = document.getElementById('managerUploadInput');
    let managerCurrent = '';
    let managerParent = null;
    let managerEntries = [];
    let managerSelected = new Set();
    document.getElementById('btnManager').onclick = () => {
      const show = managerPanel.style.display !== 'flex';
      managerPanel.style.display = show ? 'flex' : 'none';
      document.getElementById('dropZone').style.display = show ? 'none' : '';
      document.getElementById('fileList').style.display = show ? 'none' : '';
      document.getElementById('btnRefreshFiles').style.display = show ? 'none' : '';
      document.getElementById('btnManager').textContent = show ? 'Back to quick Downloads sharing' : 'Advanced download / upload tool';
      if (show) managerBrowse(managerCurrent);
    };
    async function managerBrowse(path) {
      managerStatus.textContent = 'Loading...';
      try {
        const response = await fetch('/manager/list?path=' + encodeURIComponent(path || ''), {headers:authHeaders(),cache:'no-store'});
        if (!response.ok) throw new Error(await response.text());
        const data = await response.json();
        managerCurrent = data.path;
        managerParent = data.parent;
        managerEntries = data.items;
        managerSelected.clear();
        managerPathEl.textContent = managerCurrent || 'Host drives';
        managerRender();
        managerStatus.textContent = data.items.length + ' item(s)';
      } catch(e) { managerStatus.textContent = 'Browse failed: ' + e.message; }
    }
    function managerRender() {
      const term = managerFilter.value.toLowerCase();
      managerItems.textContent = '';
      for (const entry of managerEntries.filter(x => x.name.toLowerCase().includes(term))) {
        const row = document.createElement('div');
        row.style.cssText = 'display:flex;align-items:center;gap:6px;padding:5px;border-bottom:1px solid #444';
        if (!entry.dir) {
          const box = document.createElement('input');
          box.type = 'checkbox'; box.checked = managerSelected.has(entry.path);
          box.addEventListener('change', () => { if (box.checked) managerSelected.add(entry.path); else managerSelected.delete(entry.path); });
          row.appendChild(box);
        }
        const label = document.createElement('button');
        label.type = 'button'; label.style.cssText = 'flex:1;text-align:left;background:transparent;color:#eee;border:0;overflow-wrap:anywhere;cursor:pointer';
        label.textContent = (entry.dir ? '📁 ' : '📄 ') + entry.name + (entry.dir ? '' : ' (' + formatBytes(entry.size) + ')');
        label.title = entry.path;
        label.onclick = () => entry.dir ? managerBrowse(entry.path) : managerDownload(entry.path);
        row.appendChild(label);
        managerItems.appendChild(row);
      }
    }
    managerFilter.addEventListener('input', managerRender);
    document.getElementById('managerDrives').onclick = () => managerBrowse('');
    document.getElementById('managerUp').onclick = () => managerBrowse(managerParent || '');
    document.getElementById('managerRefresh').onclick = () => managerBrowse(managerCurrent);
    async function managerDownload(path) {
      managerStatus.textContent = 'Downloading ' + path + '...';
      try {
        const res = await fetch('/manager/download?path=' + encodeURIComponent(path), {headers:authHeaders()});
        if (!res.ok) throw new Error(await res.text());
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a'); a.href = url;
        a.download = path.split('\\').pop(); document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        managerStatus.textContent = 'Downloaded ' + a.download;
      } catch(e) { managerStatus.textContent = 'Download failed: ' + e.message; }
    }
    document.getElementById('managerDownloadSelected').onclick = async () => {
      const files = Array.from(managerSelected);
      if (!files.length) { managerStatus.textContent = 'Select files first.'; return; }
      for (const path of files) await managerDownload(path);
    };
    document.getElementById('managerUploadButton').onclick = () => {
      if (!managerCurrent) { managerStatus.textContent = 'Open a folder first.'; return; }
      managerUploadInput.click();
    };
    managerUploadInput.onchange = async () => {
      const files = Array.from(managerUploadInput.files || []);
      managerUploadInput.value = '';
      for (const file of files) {
        managerStatus.textContent = 'Uploading ' + file.name + '...';
        try {
          const res = await fetch('/manager/upload?path=' + encodeURIComponent(managerCurrent) + '&name=' + encodeURIComponent(file.name) + '&mtime=' + encodeURIComponent(file.lastModified),
            {method:'POST',headers:authHeaders(),body:file});
          if (!res.ok) throw new Error(await res.text());
          managerStatus.textContent = 'Uploaded as ' + await res.text();
        } catch(e) { managerStatus.textContent = 'Upload failed: ' + e.message; break; }
      }
      managerBrowse(managerCurrent);
    };
  function setToolbarHidden(hidden) {
    document.body.classList.toggle('bar-hidden', hidden);
    if (!hidden) canvas.focus();
  }

  btnFullscreen.onclick = async () => {
    setToolbarHidden(true);
    try {
      if (!document.fullscreenElement && document.documentElement.requestFullscreen) {
        await document.documentElement.requestFullscreen();
      }
    } catch { }
    canvas.focus({preventScroll:true});
  };

  btnRestoreBar.onclick = async () => {
    setToolbarHidden(false);
    try {
      if (document.fullscreenElement && document.exitFullscreen) {
        await document.exitFullscreen();
      }
    } catch { }
  };

  document.addEventListener('fullscreenchange', () => {
    if (document.fullscreenElement) canvas.focus({preventScroll:true});
    if (!document.fullscreenElement) {
      setToolbarHidden(false);
    }
  });

    // Touch gestures are translated to standard VNC pointer events.
    // Mouse input and desktop controls remain unchanged.
    canvas.style.touchAction = 'none';
  canvas.classList.add('fit');
  btnScale.onclick = () => {
    fitMode = !fitMode;
    canvas.classList.toggle('fit', fitMode);
    btnScale.textContent = fitMode ? 'Scale: Fit' : 'Scale: 1:1';
  };

    document.getElementById('btnVideo').onclick = async () => {
      // Open immediately on the user gesture, avoiding popup blockers.
      const tab = window.open('about:blank', '_blank');
      if (!tab) { statusEl.textContent = 'Allow popups to open the video player'; return; }
      try {
        const response = await fetch('/video/launch', {headers:authHeaders(), cache:'no-store'});
        if (!response.ok) throw new Error('Video login failed (HTTP ' + response.status + ')');
        const ticket = await response.text();
        tab.location.replace('/video/player?ticket=' + encodeURIComponent(ticket));
      } catch (e) { try { tab.close(); } catch (_) {} statusEl.textContent = e.message; }
    };
  btnFiles.onclick = () => {
    fileDrawer.classList.toggle('open');
    if (fileDrawer.classList.contains('open')) refreshFiles();
  };
  document.getElementById('btnCloseFiles').onclick = () => fileDrawer.classList.remove('open');
  btnRefreshFiles.onclick = () => refreshFiles();
  dropZone.onclick = () => fileInput.click();
  dropZone.ondragover = e => { e.preventDefault(); dropZone.classList.add('drag'); };
  dropZone.ondragleave = () => dropZone.classList.remove('drag');
  dropZone.ondrop = e => {
    e.preventDefault();
    dropZone.classList.remove('drag');
    if (e.dataTransfer.files && e.dataTransfer.files.length) uploadFiles(Array.from(e.dataTransfer.files));
  };
  fileInput.onchange = () => {
    if (fileInput.files && fileInput.files.length) uploadFiles(Array.from(fileInput.files));
    fileInput.value = '';
  };

  function authHeaders() {
    const h = {};
    if (pwdEl.value) h['X-Vnc-Auth'] = pwdEl.value;
    return h;
  }

  function formatBytes(b) {
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    return (b / 1048576).toFixed(2) + ' MB';
  }

  async function refreshFiles() {
    fileStatus.textContent = 'Loading list...';
    try {
      const res = await fetch('/files/list', { headers: authHeaders() });
      if (!res.ok) { fileStatus.textContent = 'Error: ' + res.statusText; return; }
      const items = await res.json();
      fileList.innerHTML = '';
      if (!items.length) {
        fileStatus.textContent = 'SharedFiles folder is empty.';
        return;
      }
      fileStatus.textContent = items.length + ' file(s) in SharedFiles';
      for (const f of items) {
        const row = document.createElement('div');
        row.className = 'fItem';

        const meta = document.createElement('div');
        meta.className = 'fMeta';
        meta.title = f.name;

        const nameSpan = document.createElement('span');
        nameSpan.className = 'fName';
        nameSpan.textContent = f.name;

        const subSpan = document.createElement('span');
        subSpan.className = 'fSub';
        subSpan.textContent = f.mtime + '  •  ' + formatBytes(f.size);

        meta.appendChild(nameSpan);
        meta.appendChild(subSpan);

        const dl = document.createElement('button');
        dl.className = 'fBtn';
        dl.textContent = 'Download';
        dl.onclick = () => downloadFile(f.name);

        row.appendChild(meta);
        row.appendChild(dl);
        fileList.appendChild(row);
      }
    } catch (e) {
      fileStatus.textContent = 'Failed to load file list.';
    }
  }

  async function downloadFile(name) {
    fileStatus.textContent = 'Downloading ' + name + '...';
    try {
      const res = await fetch('/files/download?name=' + encodeURIComponent(name), { headers: authHeaders() });
      if (!res.ok) { fileStatus.textContent = 'Download failed: ' + res.statusText; return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      fileStatus.textContent = 'Downloaded ' + name;
    } catch {
      fileStatus.textContent = 'Download error.';
    }
  }

  async function uploadFiles(files) {
    const batch = Array.from(files);
    let completed = 0;
    for (const file of batch) {
      fileStatus.textContent = 'Sending ' + (completed + 1) + '/' + batch.length + ': ' + file.name + '...';
      try {
        const res = await fetch('/files/upload?name=' + encodeURIComponent(file.name) + '&mtime=' + encodeURIComponent(file.lastModified), {
          method: 'POST',
          headers: authHeaders(),
          body: file
        });
        const txt = await res.text();
        if (!res.ok) {
          fileStatus.textContent = 'Upload failed: ' + txt;
          return;
        }
        completed++;
      fileStatus.textContent = 'Sent ' + completed + '/' + batch.length + ': ' + txt;
      } catch {
        fileStatus.textContent = 'Upload error for ' + file.name;
        return;
      }
    }
    await refreshFiles();
    fileStatus.textContent = 'Sent ' + completed + '/' + batch.length + ' file(s).';
  }

  function sendClipPacket(subType, bytes) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    lastDataMs = Date.now();
    const len = bytes.length;
    const pkt = new Uint8Array(6 + len);
    pkt[0] = 0xFE;
    pkt[1] = subType;
    pkt[2] = (len >>> 24) & 0xFF;
    pkt[3] = (len >>> 16) & 0xFF;
    pkt[4] = (len >>> 8) & 0xFF;
    pkt[5] = len & 0xFF;
    if (len > 0) pkt.set(bytes, 6);
    ws.send(pkt);
    lastDataMs = Date.now();
  }

  function sendAutoClipToggle(enabled) {
    sendClipPacket(0x04, new Uint8Array([enabled ? 1 : 0]));
  }

  btnAutoClip.onclick = () => {
    autoClipEnabled = !autoClipEnabled;
    btnAutoClip.classList.toggle('active', autoClipEnabled);
    btnAutoClip.textContent = autoClipEnabled ? 'Auto Clip: ON' : 'Auto Clip: OFF';
    sendAutoClipToggle(autoClipEnabled);
    if (autoClipEnabled) sendBrowserClipboardToPc(true);
  };

  function quickBytesSig(prefix, bytes) {
    let h = 2166136261;
    const step = Math.max(1, Math.floor(bytes.length / 96));
    for (let i = 0; i < bytes.length; i += step) {
      h ^= bytes[i];
      h = Math.imul(h, 16777619);
    }
    return prefix + ':' + bytes.length + ':' + (h >>> 0);
  }

  async function blobToPngBytes(blob) {
    if (!blob) throw new Error('Empty clipboard blob');
    if (blob.type === 'image/png') {
      return new Uint8Array(await blob.arrayBuffer());
    }
    const bmp = await createImageBitmap(blob);
    try {
      const c = document.createElement('canvas');
      c.width = Math.max(1, bmp.width);
      c.height = Math.max(1, bmp.height);
      const g = c.getContext('2d');
      g.drawImage(bmp, 0, 0);
      const pngBlob = await new Promise((resolve, reject) => {
        c.toBlob(b => b ? resolve(b) : reject(new Error('canvas.toBlob returned null')), 'image/png');
      });
      return new Uint8Array(await pngBlob.arrayBuffer());
    } finally {
      if (bmp && typeof bmp.close === 'function') bmp.close();
    }
  }

  function pushTextToPc(txt, labelPrefix) {
    const raw = new TextEncoder().encode(txt);
    lastSentClipSig = quickBytesSig('T', raw);
    sendClipPacket(0x01, raw);
    statusEl.textContent = labelPrefix + ' (' + txt.length + ' chars) -> PC';
  }

  async function pushPngBytesToPc(pngBytes, labelPrefix) {
    if (!pngBytes || !pngBytes.length) return;
    if (pngBytes.length > 33554432) { statusEl.textContent = 'Image too large (32 MiB PNG safety limit)'; return; }
    sendingClip = true;
    lastDataMs = Date.now();
    try {
      lastSentClipSig = quickBytesSig('I', pngBytes);
      sendClipPacket(0x02, pngBytes);
      statusEl.textContent = labelPrefix + ' (' + formatBytes(pngBytes.length) + ') sent; waiting for PC confirmation...';
    } finally {
      sendingClip = false;
      lastDataMs = Date.now();
    }
  }

  // silentIfUnchanged == true: auto-sync (text only, never auto-pushes images)
  // silentIfUnchanged == false: manual button (pushes image if present, else text)
  async function sendBrowserClipboardToPc(silentIfUnchanged) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      if (!silentIfUnchanged) statusEl.textContent = 'Connect first before sending clipboard';
      return;
    }
    if (!silentIfUnchanged) {
      sendingClip = true;
      lastDataMs = Date.now();
    }
    try {
      if (navigator.clipboard && navigator.clipboard.read) {
        const items = await navigator.clipboard.read();
        for (const item of items) {
          const imgType = item.types.find(t => t.startsWith('image/'));
          if (imgType) {
            if (silentIfUnchanged) return;
            const blob = await item.getType(imgType);
            const pngBytes = await blobToPngBytes(blob);
            const sig = quickBytesSig('I', pngBytes);
            if (silentIfUnchanged && sig === lastSentClipSig) return;
            await pushPngBytesToPc(pngBytes, 'Clipped image');
            return;
          }
          if (item.types.includes('text/plain')) {
            const blob = await item.getType('text/plain');
            const txt = await blob.text();
            const raw = new TextEncoder().encode(txt);
            const sig = quickBytesSig('T', raw);
            if (silentIfUnchanged && sig === lastSentClipSig) return;
            pushTextToPc(txt, 'Clipped text');
            return;
          }
        }
      }
      if (navigator.clipboard && navigator.clipboard.readText) {
        const txt = await navigator.clipboard.readText();
        const raw = new TextEncoder().encode(txt);
        const sig = quickBytesSig('T', raw);
        if (silentIfUnchanged && sig === lastSentClipSig) return;
        pushTextToPc(txt, 'Clipped text');
        return;
      }
    } catch (e) {
      console.error('Clipboard send failed:', e);
      if (!silentIfUnchanged) {
        statusEl.textContent = 'Clip send error: ' + (e && e.message ? e.message : (e && e.name ? e.name : 'blocked'));
      }
    } finally {
      if (!silentIfUnchanged) {
        sendingClip = false;
        lastDataMs = Date.now();
      }
    }
  }

  async function flushPendingIncomingPng() {
    if (!pendingIncomingPng) return false;
    const bytes = pendingIncomingPng;
    try {
      const ok = await writePngToBrowserClipboard(bytes);
      if (ok) {
        pendingIncomingPng = null;
        statusEl.textContent = 'Synced PC image (' + formatBytes(bytes.length) + ')';
        return true;
      }
    } catch { }
    return false;
  }

  setInterval(() => {
    if (!autoClipEnabled || state === 'IDLE' || !document.hasFocus()) return;
      if (Date.now() < hostClipboardWriteUntil) return;
    if (pendingIncomingPng || sendingClip || clipboardRequestTimer !== null) return;
    sendBrowserClipboardToPc(true);
  }, 1000);

  window.addEventListener('focus', async () => {
    if (state === 'IDLE') return;
    if (await flushPendingIncomingPng()) return;
    if (!autoClipEnabled) return;
    sendBrowserClipboardToPc(true);
  });

  window.addEventListener('pointerdown', async () => {
    if (pendingIncomingPng) await flushPendingIncomingPng();
  });

  btnSendClip.onclick = () => sendBrowserClipboardToPc(false);
  let clipboardRequestTimer = null;
  function clearClipboardRequestTimer() {
    if (clipboardRequestTimer !== null) {
      clearTimeout(clipboardRequestTimer);
      clipboardRequestTimer = null;
    }
  }
  btnGetClip.onclick = async () => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    if (await flushPendingIncomingPng()) return;
    clearClipboardRequestTimer();
    statusEl.textContent = 'Requesting PC clipboard...';
    sendClipPacket(0x03, new Uint8Array(0));
    clipboardRequestTimer = setTimeout(() => {
      clipboardRequestTimer = null;
      if (statusEl.textContent === 'Requesting PC clipboard...')
        statusEl.textContent = 'PC clipboard request timed out (10 s); check host log';
    }, 10000);
  };

  window.addEventListener('paste', async e => {
    if (state === 'IDLE' || !e.clipboardData) return;
    if (document.activeElement && (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'TEXTAREA')) return;
    const cd = e.clipboardData;
    if (cd.items && cd.items.length) {
      for (const it of cd.items) {
        if (it.type && it.type.startsWith('image/')) {
          const f = it.getAsFile();
          if (f) {
            e.preventDefault();
            sendingClip = true;
            lastDataMs = Date.now();
            try {
              const pngBytes = await blobToPngBytes(f);
              await pushPngBytesToPc(pngBytes, 'Pasted image');
            } finally {
              sendingClip = false;
              lastDataMs = Date.now();
            }
            return;
          }
        }
      }
    }
    const txt = cd.getData('text/plain');
    if (txt) {
      e.preventDefault();
      pushTextToPc(txt, 'Pasted text');
    }
  });

  async function writeTextToBrowserClipboard(txt) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(txt);
        return true;
      }
    } catch { }
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { }
    ta.remove();
    return ok;
  }

  async function writePngToBrowserClipboard(pngBytes) {
    if (!navigator.clipboard || !navigator.clipboard.write || typeof ClipboardItem === 'undefined') {
      return false;
    }
    const copy = new Uint8Array(pngBytes.length);
    copy.set(pngBytes);
    const blob = new Blob([copy], { type: 'image/png' });
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
    return true;
  }

  async function handleIncomingClipboard(subType, dataBytes) {
    clearClipboardRequestTimer();
    if (subType === 0x05) {
      const msg = new TextDecoder().decode(dataBytes);
      statusEl.textContent = msg.startsWith('OK:') ? 'PC clipboard: ' + msg.slice(3) : 'Clipboard transfer failed: ' + msg.replace(/^ERROR:/, '');
      return;
    }
    if (subType === 0x01) {
      pendingIncomingPng = null;
      const txt = new TextDecoder().decode(dataBytes);
      lastSentClipSig = quickBytesSig('T', dataBytes);
        hostClipboardWriteUntil = Date.now() + 2000;
      const ok = await writeTextToBrowserClipboard(txt);
      statusEl.textContent = (ok ? 'Synced PC text' : 'PC text ready') + ' (' + txt.length + ' chars)';
    } else if (subType === 0x02) {
      lastSentClipSig = quickBytesSig('I', dataBytes);
      try {
        const ok = await writePngToBrowserClipboard(dataBytes);
        if (ok) {
          pendingIncomingPng = null;
          statusEl.textContent = 'Synced PC image (' + formatBytes(dataBytes.length) + ')';
        } else {
          pendingIncomingPng = dataBytes;
          statusEl.textContent = 'PC image (' + formatBytes(dataBytes.length) + ') - click page or Get PC Clip';
        }
      } catch (e) {
        pendingIncomingPng = dataBytes;
        statusEl.textContent = 'PC image (' + formatBytes(dataBytes.length) + ') - click page or Get PC Clip';
      }
    }
  }

  const LUT16to32 = new Uint32Array(65536);
  for (let p = 0; p < 65536; p++) {
    const r5 = (p >> 11) & 0x1F;
    const g6 = (p >> 5) & 0x3F;
    const b5 = p & 0x1F;
    const r8 = (r5 << 3) | (r5 >> 2);
    const g8 = (g6 << 2) | (g6 >> 4);
    const b8 = (b5 << 3) | (b5 >> 2);
    LUT16to32[p] = (0xFF000000 | (b8 << 16) | (g8 << 8) | r8) >>> 0;
  }

  class FastReader {
    constructor() {
      this.buf = new Uint8Array(1048576);
      this.head = 0;
      this.tail = 0;
    }
    get length() { return this.tail - this.head; }
    push(u8) {
      const n = u8.length;
      if (this.tail + n > this.buf.length) {
        const unread = this.length;
        if (unread + n <= this.buf.length) {
          this.buf.copyWithin(0, this.head, this.tail);
        } else {
          let newCap = this.buf.length * 2;
          while (newCap < unread + n) newCap *= 2;
          const next = new Uint8Array(newCap);
          next.set(this.buf.subarray(this.head, this.tail), 0);
          this.buf = next;
        }
        this.head = 0;
        this.tail = unread;
      }
      this.buf.set(u8, this.tail);
      this.tail += n;
    }
    peekU8() { return this.length >= 1 ? this.buf[this.head] : -1; }
    readBytes(n) {
      if (this.length < n) return null;
      const view = this.buf.subarray(this.head, this.head + n);
      this.head += n;
      if (this.head === this.tail) { this.head = 0; this.tail = 0; }
      return view;
    }
    readU8() {
      if (this.length < 1) return -1;
      const v = this.buf[this.head++];
      if (this.head === this.tail) { this.head = 0; this.tail = 0; }
      return v;
    }
    readU16BE() {
      if (this.length < 2) return -1;
      const v = (this.buf[this.head] << 8) | this.buf[this.head + 1];
      this.head += 2;
      if (this.head === this.tail) { this.head = 0; this.tail = 0; }
      return v;
    }
    readU32BE() {
      if (this.length < 4) return -1;
      const v = ((this.buf[this.head] << 24) | (this.buf[this.head + 1] << 16) | (this.buf[this.head + 2] << 8) | this.buf[this.head + 3]) >>> 0;
      this.head += 4;
      if (this.head === this.tail) { this.head = 0; this.tail = 0; }
      return v;
    }
  }

  const vncDesEncrypt = (() => {
    const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
    const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
    const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
    const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
    const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
    const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
    const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
    const S = [
      [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
      [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
      [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
      [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
      [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
      [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
      [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
      [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ];
    const permute = (bits, table) => table.map(idx => bits[idx - 1]);
    const bytesToBits = (bytes) => {
      const bits = [];
      for (let b of bytes) for (let i = 7; i >= 0; i--) bits.push((b >> i) & 1);
      return bits;
    };
    const bitsToBytes = (bits) => {
      const out = new Uint8Array(bits.length / 8);
      for (let i = 0; i < out.length; i++) {
        let v = 0;
        for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j];
        out[i] = v;
      }
      return out;
    };
    const revByte = (b) => {
      let r = 0;
      for (let i = 0; i < 8; i++) { r = (r << 1) | (b & 1); b >>= 1; }
      return r;
    };
    function encryptBlock(block8, key8) {
      let kb = bytesToBits(key8);
      let cd = permute(kb, PC1);
      let C = cd.slice(0, 28), D = cd.slice(28, 56);
      const subkeys = [];
      for (let r = 0; r < 16; r++) {
        const s = SHIFTS[r];
        C = C.slice(s).concat(C.slice(0, s));
        D = D.slice(s).concat(D.slice(0, s));
        subkeys.push(permute(C.concat(D), PC2));
      }
      let msg = permute(bytesToBits(block8), IP);
      let L = msg.slice(0, 32), R = msg.slice(32, 64);
      for (let r = 0; r < 16; r++) {
        const expR = permute(R, E);
        const xored = expR.map((b, i) => b ^ subkeys[r][i]);
        let sOut = [];
        for (let i = 0; i < 8; i++) {
          const chunk = xored.slice(i * 6, i * 6 + 6);
          const row = (chunk[0] << 1) | chunk[5];
          const col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4];
          const val = S[i][row * 16 + col];
          for (let bit = 3; bit >= 0; bit--) sOut.push((val >> bit) & 1);
        }
        const fOut = permute(sOut, P);
        const nextR = L.map((b, i) => b ^ fOut[i]);
        L = R; R = nextR;
      }
      return bitsToBytes(permute(R.concat(L), FP));
    }
    return function(challenge16, password) {
      const key = new Uint8Array(8);
      for (let i = 0; i < 8 && i < password.length; i++) key[i] = revByte(password.charCodeAt(i) & 0xFF);
      const out = new Uint8Array(16);
      out.set(encryptBlock(challenge16.subarray(0, 8), key), 0);
      out.set(encryptBlock(challenge16.subarray(8, 16), key), 8);
      return out;
    };
  })();

  let ws = null;
  let rx = new FastReader();
  let state = 'IDLE';
  let serverMinor = 8;
  let rfbVersionSent = false;
  let fbWidth = 0, fbHeight = 0;
  let fullImg = null;
  let fullOut32 = null;
  let rectCount = 0;
  let curRect = null;
  let buttonMask = 0;
  let lastErrorText = '';

  let frameCounter = 0;
  let paintedFrames = 0;
  let perfDecodedMs = 0;
  let perfRenderMs = 0;
  let perfBytesAtSample = 0;
  let lastFrameRequestAt = 0;
  let updateRequestTimer = null;
  let renderQueued = false;
  let renderGeneration = 0;
  let dirtyRegions = [];
  const maxDirtyRegions = 48;

  setInterval(() => {
    if (browserPerfEnabled) {
      const mbps = (receivedBytes - perfBytesAtSample) / (1024 * 1024);
      fpsEl.textContent = frameCounter + ' updates/s, ' + paintedFrames + ' draws/s, ' + mbps.toFixed(2) + ' MiB/s';
      fpsEl.title = 'Decode: ' + perfDecodedMs.toFixed(1) + ' ms/s; Canvas: ' + perfRenderMs.toFixed(1) + ' ms/s';
    } else { fpsEl.textContent = frameCounter + ' FPS'; fpsEl.title = ''; }
    perfBytesAtSample = receivedBytes;
    frameCounter = paintedFrames = 0;
    perfDecodedMs = perfRenderMs = 0;
  }, 1000);

  function setFatalStatus(msg) {
    lastErrorText = msg;
    statusEl.textContent = msg;
  }

  // Decode immediately to the persistent BGRA-compatible ImageData and only
  // paint on the next animation frame. Both embedded and external RFB benefit.
  function markDirty(x, y, w, h) {
    if (w <= 0 || h <= 0) return;
    // Merge touching/overlapping regions to reduce Canvas API calls.
    let merged = false;
    for (const b of dirtyRegions) {
      if (x <= b.x + b.w && b.x <= x + w && y <= b.y + b.h && b.y <= y + h) {
        const x2 = Math.max(b.x + b.w, x + w), y2 = Math.max(b.y + b.h, y + h);
        b.x = Math.min(b.x, x); b.y = Math.min(b.y, y);
        b.w = x2 - b.x; b.h = y2 - b.y;
        merged = true;
        break;
      }
    }
    if (!merged && dirtyRegions.length < maxDirtyRegions) dirtyRegions.push({x, y, w, h});
    else if (!merged) {
      // Preserve all changes even when a frame contains many small rects.
      const b = dirtyRegions[dirtyRegions.length - 1];
      const x2 = Math.max(b.x + b.w, x + w), y2 = Math.max(b.y + b.h, y + h);
      b.x = Math.min(b.x, x); b.y = Math.min(b.y, y);
      b.w = x2 - b.x; b.h = y2 - b.y;
    }
    if (!renderQueued) {
      renderQueued = true;
      const generation = renderGeneration;
      requestAnimationFrame(() => {
        if (generation !== renderGeneration) return;
        renderQueued = false;
        if (!fullImg || !dirtyRegions.length) return;
        const start = performance.now();
        const regions = dirtyRegions;
        dirtyRegions = [];
        for (const b of regions) ctx.putImageData(fullImg, 0, 0, b.x, b.y, b.w, b.h);
        paintedFrames++;
        if (browserPerfEnabled) perfRenderMs += performance.now() - start;
      });
    }
  }

  function drawRawRect16(x, y, w, h, bytes) {
    if (w <= 0 || h <= 0 || !fullImg) return;
    let s = 0;
    for (let row = y; row < y + h; row++) {
      let dstIdx = row * fbWidth + x;
      for (let col = 0; col < w; col++, s += 2) {
        fullOut32[dstIdx++] = LUT16to32[bytes[s] | (bytes[s + 1] << 8)];
      }
    }
    markDirty(x, y, w, h);
  }

  function drawCopyRect(x, y, w, h, sx, sy) {
    // Copy from the decoded framebuffer (not the lagging painted canvas).
    // Reverse row order when destination overlaps source from below.
    if (y > sy) {
      for (let r = h - 1; r >= 0; r--)
        fullOut32.copyWithin((y + r) * fbWidth + x, (sy + r) * fbWidth + sx, (sy + r) * fbWidth + sx + w);
    } else {
      for (let r = 0; r < h; r++)
        fullOut32.copyWithin((y + r) * fbWidth + x, (sy + r) * fbWidth + sx, (sy + r) * fbWidth + sx + w);
    }
    markDirty(x, y, w, h);
  }

  function sendBytes(arr) {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(new Uint8Array(arr));
  }

  let framebufferRequestPending = false;
  let firstFramebufferReceived = false;
  let initialFrameRetryCount = 0;
  let rectangleStartedMs = 0;
  let lastRectangleWarningMs = 0;
  let parserBusy = false;
  let parserRetryQueued = false;
  let recoveryCloseTimer = null;
  function requestFramebufferUpdate(incremental) {
    if (!ws || ws.readyState !== WebSocket.OPEN || state !== 'NORMAL' || framebufferRequestPending) return false;
    const gap = Math.max(0, 1000 / browserMaxFps - (performance.now() - lastFrameRequestAt));
    if (gap > 2) {
      if (updateRequestTimer === null) {
        const conn = ws;
        updateRequestTimer = setTimeout(() => {
          updateRequestTimer = null;
          if (ws === conn) requestFramebufferUpdate(incremental);
        }, Math.ceil(gap));
      }
      return false;
    }
    framebufferRequestPending = true;
    lastFrameRequestAt = performance.now();
    lastFramebufferRequestMs = Date.now();
    const msg = new Uint8Array(10);
    msg[0] = 3;
    msg[1] = incremental ? 1 : 0;
    msg[6] = (fbWidth >> 8) & 0xFF; msg[7] = fbWidth & 0xFF;
    msg[8] = (fbHeight >> 8) & 0xFF; msg[9] = fbHeight & 0xFF;
    sendBytes(msg);
    return true;
  }

  function sendPixelFormatAndEncodings() {
    const spf = new Uint8Array(20);
    spf[0] = 0;
    spf[4] = 16; spf[5] = 16; spf[6] = 0; spf[7] = 1;
    spf[8] = 0; spf[9] = 31;
    spf[10] = 0; spf[11] = 63;
    spf[12] = 0; spf[13] = 31;
    spf[14] = 11; spf[15] = 5; spf[16] = 0;
    sendBytes(spf);

    const se = new Uint8Array(16);
    se[0] = 2;
    se[2] = 0; se[3] = 3;
    se[7] = 2;   // RRE (solid-color compression, lossless)
    se[11] = 1;  // CopyRect
    se[15] = 0;  // Raw fallback
    sendBytes(se);
  }

  function sendPointerEvent(x, y, mask) {
    const msg = new Uint8Array(6);
    msg[0] = 5;
    msg[1] = mask;
    msg[2] = (x >> 8) & 0xFF; msg[3] = x & 0xFF;
    msg[4] = (y >> 8) & 0xFF; msg[5] = y & 0xFF;
    sendBytes(msg);
  }

  function sendKeyEvent(keysym, down) {
    const msg = new Uint8Array(8);
    msg[0] = 4;
    msg[1] = down ? 1 : 0;
    msg[4] = (keysym >>> 24) & 0xFF;
    msg[5] = (keysym >>> 16) & 0xFF;
    msg[6] = (keysym >>> 8) & 0xFF;
    msg[7] = keysym & 0xFF;
    sendBytes(msg);
  }

  function finishRect() {
    rectCount--;
    if (rectCount > 0) {
      state = 'RECT_HEADER';
    } else {
      frameCounter++;
      state = 'NORMAL';
      requestFramebufferUpdate(true);
    }
  }

  function processRfb() {
    if (parserBusy) { queueParserRetry(); return; }
    parserBusy = true;
    try {
    while (true) {


      if (state === 'VERSION') {
        const b = rx.readBytes(12);
        if (!b) return;
        const verStr = new TextDecoder().decode(b);
        if (!/^RFB 003\.\d{3}\n$/.test(verStr) || rfbVersionSent) {
          diagnostic('INVALID OR DUPLICATE RFB VERSION');
          ws.close(); return;
        }
        rfbVersionSent = true;
        diagnostic('RFB VERSION RECEIVED', 'version=' + verStr.trim());
        serverMinor = parseInt(verStr.slice(8, 11), 10) || 8;
        const reply = serverMinor >= 8 ? 'RFB 003.008\n' : (serverMinor >= 7 ? 'RFB 003.007\n' : 'RFB 003.003\n');
        sendBytes(new TextEncoder().encode(reply));
        state = serverMinor >= 7 ? 'SEC_TYPES_COUNT' : 'SEC_TYPE_33';
      }
      else if (state === 'SEC_TYPE_33') {
        if (rx.length < 4) return;
        const sec = rx.readU32BE();
        if (sec === 1) sendClientInit();
        else if (sec === 2) state = 'VNC_AUTH';
        else { setFatalStatus('Unsupported VNC security type: ' + sec); ws.close(); return; }
      }
      else if (state === 'SEC_TYPES_COUNT') {
        const n = rx.readU8();
        if (n < 0) return;
        if (n === 0) { state = 'ERROR_REASON_LEN'; continue; }
        if (n > 16) { diagnostic('INVALID SECURITY LIST', 'count=' + n); ws.close(); return; }
        state = 'SEC_TYPES_LIST_' + n;
      }
      else if (state.startsWith('SEC_TYPES_LIST_')) {
        const n = parseInt(state.split('_')[3], 10);
        const types = rx.readBytes(n);
        if (!types) return;
        if (types.includes(1)) {
          sendBytes([1]);
          state = serverMinor >= 8 ? 'SEC_RESULT' : 'CLIENT_INIT';
          if (state === 'CLIENT_INIT') sendClientInit();
        } else if (types.includes(2)) {
          diagnostic('RFB SECURITY SELECTED', 'type=2');
          sendBytes([2]);
          state = 'VNC_AUTH';
        } else {
          setFatalStatus('Server requires unsupported auth: [' + Array.from(types).join(',') + ']');
          ws.close();
          return;
        }
      }
      else if (state === 'VNC_AUTH') {
        const challenge = rx.readBytes(16);
        if (!challenge) return;
        diagnostic('VNC AUTH RESPONSE', 'passwordPresent=' + Boolean(pwdEl.value));
      sendBytes(vncDesEncrypt(challenge, pwdEl.value || ''));
        state = 'SEC_RESULT';
      }
      else if (state === 'SEC_RESULT') {
        if (rx.length < 4) return;
        const res = rx.readU32BE();
        if (res === 0) { diagnostic('VNC AUTH SUCCEEDED'); sendClientInit(); }
        else {
          diagnostic('VNC AUTH FAILED', 'passwordPresent=' + Boolean(pwdEl.value));
        setFatalStatus('Authentication failed');
          if (serverMinor >= 8) state = 'ERROR_REASON_LEN';
          else { ws.close(); return; }
        }
      }
      else if (state === 'ERROR_REASON_LEN') {
        if (rx.length < 4) return;
        const len = rx.readU32BE();
        state = 'ERROR_REASON_' + len;
      }
      else if (state.startsWith('ERROR_REASON_')) {
        const len = parseInt(state.split('_')[2], 10);
        const msg = rx.readBytes(len);
        if (!msg) return;
        setFatalStatus('VNC Error: ' + new TextDecoder().decode(msg));
        ws.close();
        return;
      }
      else if (state === 'SERVER_INIT') {
        const hdr = rx.readBytes(24);
        if (!hdr) return;
        fbWidth = (hdr[0] << 8) | hdr[1];
        fbHeight = (hdr[2] << 8) | hdr[3];
        const nameLen = ((hdr[20]<<24)|(hdr[21]<<16)|(hdr[22]<<8)|hdr[23]) >>> 0;
        state = 'SERVER_NAME_' + nameLen;
      }
      else if (state.startsWith('SERVER_NAME_')) {
        const nameLen = parseInt(state.split('_')[2], 10);
        const nameBytes = rx.readBytes(nameLen);
        if (!nameBytes) return;
        const desktopName = new TextDecoder().decode(nameBytes);
        if (!fbWidth || !fbHeight || fbWidth * fbHeight > 16000000) {
          setFatalStatus('Unsupported desktop size'); ws.close(); return;
        }
        canvas.width = fbWidth;
        canvas.height = fbHeight;
        fullImg = ctx.createImageData(fbWidth, fbHeight);
        fullOut32 = new Uint32Array(fullImg.data.buffer);
        ctx.fillStyle = '#000';
        ctx.fillRect(0, 0, fbWidth, fbHeight);

        statusEl.textContent = desktopName + ' (' + fbWidth + 'x' + fbHeight + ')';
        canvas.focus();
        btnCad.disabled = false;
        btnSendClip.disabled = false;
        btnGetClip.disabled = false;

        sendPixelFormatAndEncodings();
        sendAutoClipToggle(autoClipEnabled);
        if (autoClipEnabled) sendBrowserClipboardToPc(true);
        state = 'NORMAL';
        firstFramebufferReceived = false;
        initialFrameRetryCount = 0;
        requestFramebufferUpdate(false);
      }
      else if (state === 'NORMAL') {
        const msgType = rx.peekU8();
        if (msgType < 0) return;
        if (msgType === 0) {
          if (rx.length < 4) return;
          rx.readU16BE();
          rectCount = rx.readU16BE();
          firstFramebufferReceived = true;
          framebufferRequestPending = false;
          state = rectCount > 0 ? 'RECT_HEADER' : 'NORMAL';
          if (rectCount === 0) requestFramebufferUpdate(true);
        } else if (msgType === 1) {
          if (rx.length < 6) return;
          const colors = (rx.buf[rx.head + 4] << 8) | rx.buf[rx.head + 5];
          if (!rx.readBytes(6 + colors * 6)) return;
        } else if (msgType === 2) {
          rx.readU8();
        } else if (msgType === 3) {
          if (rx.length < 8) return;
          const len = ((rx.buf[rx.head + 4]<<24)|(rx.buf[rx.head + 5]<<16)|(rx.buf[rx.head + 6]<<8)|rx.buf[rx.head + 7]) >>> 0;
          if (!rx.readBytes(8 + len)) return;
        } else {
          setFatalStatus('Unknown VNC message: ' + msgType);
          ws.close();
          return;
        }
      }
      else if (state === 'RECT_HEADER') {
        if (rx.length < 12) return;
        curRect = {
          x: rx.readU16BE(),
          y: rx.readU16BE(),
          w: rx.readU16BE(),
          h: rx.readU16BE(),
          enc: rx.readU32BE()
        };
        if ((curRect.enc === 0 || curRect.enc === 1 || curRect.enc === 2) &&
            (curRect.w <= 0 || curRect.h <= 0 || curRect.x + curRect.w > fbWidth || curRect.y + curRect.h > fbHeight)) {
          setFatalStatus('Invalid framebuffer rectangle'); ws.close(); return;
        }
        state = 'RECT_DATA';
        rectangleStartedMs = Date.now();
      }
      else if (state === 'RECT_DATA') {
        if (curRect.enc === 0) {
          const pixels = rx.readBytes(curRect.w * curRect.h * 2);
          if (!pixels) return;
          const decodeStart = browserPerfEnabled ? performance.now() : 0;
          drawRawRect16(curRect.x, curRect.y, curRect.w, curRect.h, pixels);
          if (browserPerfEnabled) perfDecodedMs += performance.now() - decodeStart;
          finishRect();
        } else if (curRect.enc === 2) {
          // RRE rectangle: 4-byte subrect count, 2-byte RGB565 background,
          // then 10 bytes per subrect (pixel + x,y,w,h).
          if (rx.length < 6) return;
          const count = ((rx.buf[rx.head] << 24) | (rx.buf[rx.head + 1] << 16) |
                         (rx.buf[rx.head + 2] << 8) | rx.buf[rx.head + 3]) >>> 0;
          if (count > curRect.w * curRect.h || count > 1000000) {
            setFatalStatus('Excessive RRE subrect count'); ws.close(); return;
          }
          const len = 6 + count * 10;
          if (rx.length < len) return;
          rx.readU32BE();
          const bg = rx.readU8() | (rx.readU8() << 8);
          const t0 = browserPerfEnabled ? performance.now() : 0;
          const bgColor = LUT16to32[bg];
          for (let row = curRect.y; row < curRect.y + curRect.h; row++)
            fullOut32.fill(bgColor, row * fbWidth + curRect.x, row * fbWidth + curRect.x + curRect.w);
          for (let i = 0; i < count; i++) {
            const pix = rx.readU8() | (rx.readU8() << 8);
            const ox = rx.readU16BE(), oy = rx.readU16BE();
            const rw = rx.readU16BE(), rh = rx.readU16BE();
            if (!rw || !rh || ox + rw > curRect.w || oy + rh > curRect.h) {
              setFatalStatus('Invalid RRE subrect'); ws.close(); return;
            }
            for (let row = curRect.y + oy; row < curRect.y + oy + rh; row++)
              fullOut32.fill(LUT16to32[pix], row * fbWidth + curRect.x + ox, row * fbWidth + curRect.x + ox + rw);
          }
          markDirty(curRect.x, curRect.y, curRect.w, curRect.h);
          if (browserPerfEnabled) perfDecodedMs += performance.now() - t0;
          finishRect();
        } else if (curRect.enc === 1) {
          if (rx.length < 4) return;
          const sx = rx.readU16BE();
          const sy = rx.readU16BE();
          if (sx + curRect.w > fbWidth || sy + curRect.h > fbHeight) {
            setFatalStatus('Invalid CopyRect source'); ws.close(); return;
          }
          const decodeStart = browserPerfEnabled ? performance.now() : 0;
          drawCopyRect(curRect.x, curRect.y, curRect.w, curRect.h, sx, sy);
          if (browserPerfEnabled) perfDecodedMs += performance.now() - decodeStart;
          finishRect();
        } else {
          setFatalStatus('Unsupported encoding: ' + curRect.enc + ' at rect (' + curRect.x + ',' + curRect.y + ' ' + curRect.w + 'x' + curRect.h + ')');
          ws.close();
          return;
        }
      }
    }
    } finally { parserBusy = false; }
  }

  function queueParserRetry() {
    if (parserRetryQueued) return;
    parserRetryQueued = true;
    setTimeout(() => {
      parserRetryQueued = false;
      if (ws && ws.readyState === WebSocket.OPEN && !parserBusy) {
        try { processRfb(); }
        catch (e) { diagnostic('PARSER EXCEPTION', String(e)); triggerFrozenRecovery('parser exception'); }
      }
    }, 0);
  }

  function triggerFrozenRecovery(reason) {
    if (!autoReconnectEnabled || manualDisconnect || !ws || ws.readyState !== WebSocket.OPEN) return;
    disconnectCause = 'frozen-framebuffer';
    diagnostic('AUTO RECOVERY', reason);
    try { ws.close(1000, 'framebuffer stalled'); } catch (e) { diagnostic('RECOVERY CLOSE ERROR', String(e)); }
    if (recoveryCloseTimer) clearTimeout(recoveryCloseTimer);
    const oldSocket = ws;
    recoveryCloseTimer = setTimeout(() => {
      recoveryCloseTimer = null;
      if (ws !== oldSocket || manualDisconnect) return;
      diagnostic('RECOVERY CLOSE TIMEOUT');
      // Browser may remain CLOSING; release only this client socket and let the
      // stale callbacks be ignored. A new attempt is scheduled normally.
      ws = null;
      state = 'IDLE';
      scheduleAutoReconnect('Frozen framebuffer');
    }, 4000);
  }

  function sendClientInit() {
    sendBytes([1]);
    state = 'SERVER_INIT';
  }

  function getCanvasCoords(e) {
    const r = canvas.getBoundingClientRect();
    if (!r.width || !r.height || !fbWidth || !fbHeight) return { x: 0, y: 0 };
    const x = Math.max(0, Math.min(fbWidth - 1, Math.round((e.clientX - r.left) * (fbWidth / r.width))));
    const y = Math.max(0, Math.min(fbHeight - 1, Math.round((e.clientY - r.top) * (fbHeight / r.height))));
    return { x, y };
  }

  let pendingMove = null;
  setInterval(() => {
    if (pendingMove && state !== 'IDLE') {
      sendPointerEvent(pendingMove.x, pendingMove.y, buttonMask);
      pendingMove = null;
    }
  }, 16);

    // One finger: tap=click, hold=right-click, hold-and-move=drag.
    // Two fingers: touchpad-style scrolling, including horizontal scrolling.
    let touchGesture = null;
    let touchHoldTimer = null;
    let suppressTouchMouseUntil = 0;
    function cancelTouchHold() {
      if (touchHoldTimer !== null) { clearTimeout(touchHoldTimer); touchHoldTimer = null; }
    }
    function touchPoint(t) { return getCanvasCoords(t); }
    function touchRelease() {
      cancelTouchHold();
      if (touchGesture && touchGesture.dragging) {
        const p = touchGesture.last;
        sendPointerEvent(p.x, p.y, 0);
      }
      touchGesture = null;
    }
    function touchClick(p, mask) {
      sendPointerEvent(p.x, p.y, mask);
      sendPointerEvent(p.x, p.y, 0);
    }
    canvas.addEventListener('touchstart', e => {
      if (state === 'IDLE') return;
      canvas.focus({preventScroll:true});
      e.preventDefault();
      suppressTouchMouseUntil = Date.now() + 800;
      if (e.touches.length >= 2) {
        touchRelease();
        const a = e.touches[0], b = e.touches[1];
        touchGesture = {mode:'scroll', cx:(a.clientX+b.clientX)/2,
          cy:(a.clientY+b.clientY)/2, vx:0, vy:0,
          last:touchPoint(a), dragging:false};
        return;
      }
      const t = e.touches[0];
      const p = touchPoint(t);
      touchGesture = {mode:'tap', id:t.identifier, sx:t.clientX, sy:t.clientY,
        last:p, dragging:false, moved:false, longPressed:false};
      cancelTouchHold();
      touchHoldTimer = setTimeout(() => {
        touchHoldTimer = null;
        if (touchGesture && touchGesture.mode === 'tap' && !touchGesture.moved) {
          touchGesture.longPressed = true;
          touchClick(touchGesture.last, 4);
        }
      }, 650);
    }, {passive:false});
    canvas.addEventListener('touchmove', e => {
      if (!touchGesture || state === 'IDLE') return;
      e.preventDefault();
      if (touchGesture.mode === 'scroll') {
        if (e.touches.length < 2) return;
        const a=e.touches[0], b=e.touches[1];
        const cx=(a.clientX+b.clientX)/2, cy=(a.clientY+b.clientY)/2;
        touchGesture.vx += cx-touchGesture.cx;
        touchGesture.vy += cy-touchGesture.cy;
        touchGesture.cx=cx; touchGesture.cy=cy;
        const p=touchPoint(a);
        // 35 CSS pixels per wheel step; cap burst size.
        let count=0;
        while (Math.abs(touchGesture.vy)>=35 && count++<6) {
          const bit=touchGesture.vy>0?8:16;
          sendPointerEvent(p.x,p.y,bit); sendPointerEvent(p.x,p.y,0);
          touchGesture.vy += touchGesture.vy>0?-35:35;
        }
        count=0;
        while (Math.abs(touchGesture.vx)>=35 && count++<6) {
          const bit=touchGesture.vx>0?32:64;
          sendPointerEvent(p.x,p.y,bit); sendPointerEvent(p.x,p.y,0);
          touchGesture.vx += touchGesture.vx>0?-35:35;
        }
        return;
      }
      const t=Array.from(e.touches).find(x=>x.identifier===touchGesture.id);
      if (!t) return;
      const p=touchPoint(t); touchGesture.last=p;
      if (Math.hypot(t.clientX-touchGesture.sx,t.clientY-touchGesture.sy)>9) {
        touchGesture.moved=true;
        cancelTouchHold();
        // A one-finger swipe becomes a mouse drag after a short hold.
        // No click is generated for a swipe that begins immediately.
        if (!touchGesture.dragging && !touchGesture.longPressed) {
          touchGesture.dragging=true;
          sendPointerEvent(p.x,p.y,1);
        }
      }
      if (touchGesture.dragging) sendPointerEvent(p.x,p.y,1);
    }, {passive:false});
    canvas.addEventListener('touchend', e => {
      if (!touchGesture) return;
      e.preventDefault();
      if (touchGesture.mode === 'scroll') {
        if (e.touches.length < 2) touchRelease();
        return;
      }
      if (e.touches.length) return;
      const g=touchGesture;
      if (!g.dragging && !g.longPressed && !g.moved) touchClick(g.last,1);
      touchRelease();
    }, {passive:false});
    canvas.addEventListener('touchcancel', e => { e.preventDefault(); touchRelease(); }, {passive:false});
  canvas.addEventListener('mousemove', e => {
    if (Date.now() < suppressTouchMouseUntil || state === 'IDLE') return;
    pendingMove = getCanvasCoords(e);
  });
  canvas.addEventListener('mousedown', e => {
    if (Date.now() < suppressTouchMouseUntil || state === 'IDLE') return;
    canvas.focus();
    e.preventDefault();
    if (e.button === 0) buttonMask |= 1;
    else if (e.button === 1) buttonMask |= 2;
    else if (e.button === 2) buttonMask |= 4;
    const p = getCanvasCoords(e);
    pendingMove = null;
    sendPointerEvent(p.x, p.y, buttonMask);
  });
  window.addEventListener('mouseup', e => {
    if (Date.now() < suppressTouchMouseUntil || state === 'IDLE' || buttonMask === 0) return;
    if (e.button === 0) buttonMask &= ~1;
    else if (e.button === 1) buttonMask &= ~2;
    else if (e.button === 2) buttonMask &= ~4;
    const p = getCanvasCoords(e);
    pendingMove = null;
    sendPointerEvent(p.x, p.y, buttonMask);
  });
  canvas.addEventListener('contextmenu', e => e.preventDefault());
  const scrollSpeed = __SCROLL_SPEED__;
  // Scale actual RFB wheel ticks, not browser pixel deltas. Each wheel event
  // used to create one full 120-unit Windows wheel step regardless of deltaY.
  let wheelTickCredit = 0;
  let wheelLastDirection = 0;
  canvas.addEventListener('wheel', e => {
    if (state === 'IDLE') return;
    e.preventDefault();
    if (!Number.isFinite(e.deltaY) || e.deltaY === 0) return;
    const direction = e.deltaY < 0 ? -1 : 1;
    if (direction !== wheelLastDirection) wheelTickCredit = 0;
    wheelLastDirection = direction;
    wheelTickCredit += scrollSpeed;
    const p = getCanvasCoords(e);
    let steps = Math.min(8, Math.floor(wheelTickCredit));
    wheelTickCredit -= steps;
    const bit = direction < 0 ? 8 : 16;
    while (steps-- > 0) {
      sendPointerEvent(p.x, p.y, buttonMask | bit);
      sendPointerEvent(p.x, p.y, buttonMask);
    }
  }, { passive: false });
  const KEYSYM_MAP = {
    Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b,
    Delete: 0xffff, Home: 0xff50, Left: 0xff51, ArrowLeft: 0xff51,
    Up: 0xff52, ArrowUp: 0xff52, Right: 0xff53, ArrowRight: 0xff53,
    Down: 0xff54, ArrowDown: 0xff54, PageUp: 0xff55, PageDown: 0xff56,
    End: 0xff57, Insert: 0xff63,
    Shift: 0xffe1, Control: 0xffe3, Alt: 0xffe9, Meta: 0xffeb,
    F1: 0xffbe, F2: 0xffbf, F3: 0xffc0, F4: 0xffc1, F5: 0xffc2, F6: 0xffc3,
    F7: 0xffc4, F8: 0xffc5, F9: 0xffc6, F10: 0xffc7, F11: 0xffc8, F12: 0xffc9
  };

    function toKeysym(e) {
      if (KEYSYM_MAP[e.key]) return KEYSYM_MAP[e.key];
      if (!e.key || Array.from(e.key).length !== 1) return 0;
      const cp = e.key.codePointAt(0);
      // AltGr is exposed as Ctrl+Alt on some browsers. Preserve real Ctrl/Alt
      // shortcuts, but send AltGr's resulting character as Unicode.
      const altGraph = (e.getModifierState && e.getModifierState('AltGraph')) ||
        (e.ctrlKey && e.altKey && !e.metaKey && e.code && /^Digit[0-9]$/.test(e.code) && e.key !== e.code.slice(5));
      const printable = cp >= 0x20 && cp !== 0x7f;
      const ordinaryShortcut = (e.ctrlKey || e.altKey || e.metaKey) && !altGraph;
      if (printable && !ordinaryShortcut &&
          (altGraph || !/^[a-zA-Z0-9 ]$/.test(e.key)))
        return 0x01000000 | cp;
      return cp;
    }

  // Keep the exact keysym from keydown: e.key may change when modifiers change.
  const heldRemoteKeys = new Map();
  function releaseRemoteKeys() {
    for (const ks of heldRemoteKeys.values()) sendKeyEvent(ks, false);
    heldRemoteKeys.clear();
    // Recovery also clears modifiers whose keyup was intercepted by the browser.
    if (ws && ws.readyState === WebSocket.OPEN) {
      sendKeyEvent(0xFFFFFF02, true);
      sendKeyEvent(0xFFFFFF02, false);
    }
  }
  function remoteKeyboardTarget(e) {
    const target = e.target;
    if (target && target.closest && target.closest('input, textarea, select, button, [contenteditable], [role=dialog]')) return false;
    return document.activeElement === canvas || document.fullscreenElement !== null && document.body.classList.contains('bar-hidden');
  }
  document.addEventListener('keydown', e => {
    if (state === 'IDLE' || !remoteKeyboardTarget(e)) return;
    const ks = toKeysym(e);
    if (!ks) return;
    e.preventDefault();
      const id = e.code || e.key;
      // AltGr printable characters must not be injected while Ctrl+Alt is down.
      const altGrPrintable = e.key && Array.from(e.key).length === 1 &&
        ((e.getModifierState && e.getModifierState('AltGraph')) ||
         (e.ctrlKey && e.altKey && !e.metaKey &&
          e.code === 'Digit2' && e.key === '@'));
      if (altGrPrintable && (ks & 0xFF000000) === 0x01000000) {
        if (heldRemoteKeys.has(id)) return;
        const modifiers = [];
        for (const held of heldRemoteKeys.values()) {
          if (held === 0xffe3 || held === 0xffe9) modifiers.push(held);
        }
        for (const held of modifiers) sendKeyEvent(held, false);
        sendKeyEvent(ks, true);
        sendKeyEvent(ks, false);
        for (const held of modifiers) sendKeyEvent(held, true);
        return;
      }
    if (heldRemoteKeys.has(id)) {
      // Browser auto-repeat is a second keydown without an intervening keyup.
      // A short release/press pulse generates a repeat for both Windows and
      // Unicode-injected characters, without repeating modifier keys.
      if (e.repeat && !['Shift','Control','Alt','Meta','AltGraph'].includes(e.key)) {
        const held = heldRemoteKeys.get(id);
        sendKeyEvent(held, false);
        sendKeyEvent(held, true);
      }
      return;
    }
    heldRemoteKeys.set(id, ks);
    sendKeyEvent(ks, true);
  });
  window.addEventListener('keyup', e => {
    if (state === 'IDLE') return;
    const id = e.code || e.key;
    const ks = heldRemoteKeys.get(id);
    if (ks === undefined) return;
    e.preventDefault();
    heldRemoteKeys.delete(id);
    sendKeyEvent(ks, false);
  });
  window.addEventListener('blur', () => {
    buttonMask = 0;
    pendingMove = null;
    releaseRemoteKeys();
  });
  // Fullscreen/touch focus transitions must not discard held keys.
  // Release them when a toolbar control takes focus, or the browser loses focus.
  document.addEventListener('focusin', e => {
    if (e.target !== canvas && e.target.closest && e.target.closest('input, textarea, select, button, [contenteditable]')) releaseRemoteKeys();
  });

  btnCad.onclick = () => {
    if (state === 'IDLE') return;
    sendKeyEvent(0xFFFFFF01, true);
    sendKeyEvent(0xFFFFFF01, false);
  };

  // Connection diagnostics: available in browser console and the toolbar status tooltip.
  let disconnectCause = 'none';
  let wsOpenedAt = 0;
  let receivedMessages = 0;
  let receivedBytes = 0;
  let lastDisconnectDiagnostic = '';
  function diagnostic(reason, extra) {
    const detail = 'WebVNC ' + new Date().toISOString() + ' | ' + reason +
      ' | state=' + state + ' | visibility=' + document.visibilityState +
      ' | focus=' + document.hasFocus() + ' | sinceRxMs=' +
      Math.max(0, Date.now() - lastDataMs) + ' | rxMessages=' + receivedMessages +
      ' | rxBytes=' + receivedBytes + ' | ' + (extra || '');
    lastDisconnectDiagnostic = detail;
    statusEl.title = detail;
    console.warn(detail);
  }
  let manualDisconnect = false;
  let reconnectTimer = null;
  let watchdogTimer = null;
  let reconnectAttempt = 0;
  let lastDataMs = Date.now();
  let lastFramebufferRequestMs = 0;
  // Retry the first full framebuffer request only when no framebuffer update
  // has arrived. Normal rendering and incremental requests are unchanged.
  setInterval(() => {
    if (!ws || ws.readyState !== WebSocket.OPEN || state !== 'NORMAL' ||
        firstFramebufferReceived || !lastFramebufferRequestMs ||
        Date.now() - lastFramebufferRequestMs < 4000 || initialFrameRetryCount >= 3) return;
    initialFrameRetryCount++;
    framebufferRequestPending = false;
    if (updateRequestTimer !== null) { clearTimeout(updateRequestTimer); updateRequestTimer = null; }
    diagnostic('INITIAL FRAME RETRY', 'attempt=' + initialFrameRetryCount);
    requestFramebufferUpdate(false);
  }, 1000);
  // A single request is issued after each fully decoded update; timers never queue more.
  setInterval(() => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    if (state === 'RECT_DATA' && curRect && !parserBusy) {
      const needed = curRect.enc === 0 ? curRect.w * curRect.h * 2 : (curRect.enc === 1 ? 4 : -1);
      if (needed >= 0 && rx.length >= needed) {
        diagnostic('RECTANGLE READY - RETRY PARSER', 'expected=' + needed + ' buffered=' + rx.length);
        queueParserRetry();
      }
      if (Date.now() - rectangleStartedMs >= 15000) {
        triggerFrozenRecovery('RECT_DATA stalled for 15 seconds');
        return;
      }
    }
    if (state === 'RECT_DATA' && curRect && Date.now() - rectangleStartedMs >= 5000 && Date.now() - lastRectangleWarningMs >= 5000) {
      lastRectangleWarningMs = Date.now();
      const expected = curRect.enc === 0 ? curRect.w * curRect.h * 2 : (curRect.enc === 1 ? 4 : -1);
      diagnostic('RECTANGLE STALL', 'x=' + curRect.x + ' y=' + curRect.y + ' width=' + curRect.w + ' height=' + curRect.h + ' encoding=' + curRect.enc + ' expectedBytes=' + expected + ' bufferedBytes=' + rx.length + ' waitMs=' + (Date.now() - rectangleStartedMs));
    }
  }, 1000);

  function clearReconnectTimers() {
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    if (watchdogTimer) { clearInterval(watchdogTimer); watchdogTimer = null; }
  }

  function scheduleAutoReconnect(reason) {
    if (manualDisconnect || reconnectTimer || !autoReconnectEnabled) {
      if (!manualDisconnect && !autoReconnectEnabled) statusEl.textContent = reason + ' (auto reconnect OFF)';
      return;
    }
    const delayMs = Math.min(1000 * Math.pow(2, reconnectAttempt), 10000);
    reconnectAttempt++;
    statusEl.textContent = reason + ' [cause: ' + disconnectCause + '] - reconnecting in ' + Math.round(delayMs / 1000) + 's...';
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      startConnection(true);
    }, delayMs);
  }

  function armStallWatchdog() {
    if (watchdogTimer) { clearInterval(watchdogTimer); watchdogTimer = null; }
    if (!watchdogEnabled) return;
    watchdogTimer = setInterval(() => {
      if (!watchdogEnabled || manualDisconnect || !ws || ws.readyState !== WebSocket.OPEN) return;
      if (sendingClip) {
        lastDataMs = Date.now();
        return;
      }
      const idle = Date.now() - lastDataMs;
      if (idle > watchdogTimeoutMs) {
        if (state === 'NORMAL' && !framebufferRequestPending) requestFramebufferUpdate(true);
      }
    }, 2500);
  }

  function startConnection(isAuto) {
    if (ws && ws.readyState !== WebSocket.CLOSED) {
      diagnostic('SKIPPED OVERLAPPING CONNECTION', 'readyState=' + ws.readyState);
      return;
    }
    clearReconnectTimers();
    manualDisconnect = false;
    lastErrorText = '';
    disconnectCause = 'none';
    receivedMessages = 0;
    receivedBytes = 0;
    framebufferRequestPending = false;
    firstFramebufferReceived = false;
    initialFrameRetryCount = 0;
    lastFramebufferRequestMs = 0;
    if (updateRequestTimer !== null) { clearTimeout(updateRequestTimer); updateRequestTimer = null; }
    dirtyRegions = [];
    renderQueued = false;
    renderGeneration++;
    lastFrameRequestAt = 0;
    rectangleStartedMs = 0;
    if (recoveryCloseTimer) { clearTimeout(recoveryCloseTimer); recoveryCloseTimer = null; }
    pendingIncomingPng = null;
    sendingClip = false;
    rx = new FastReader();
    state = 'VERSION';
    rfbVersionSent = false;
    buttonMask = 0;
    lastDataMs = Date.now();

    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    ws = new WebSocket(proto + location.host + '/ws');
    ws.binaryType = 'arraybuffer';
    statusEl.textContent = isAuto ? 'Reconnecting...' : 'Connecting...';
    btnConnect.textContent = 'Disconnect';

    const socketForThisAttempt = ws;
    ws.onopen = () => {
      if (ws !== socketForThisAttempt) return;
      reconnectAttempt = 0;
      wsOpenedAt = Date.now();
      lastDataMs = Date.now();
      diagnostic('SOCKET OPEN');
      armStallWatchdog();
    };

    ws.onmessage = ev => {
      if (ws !== socketForThisAttempt) return;
      lastDataMs = Date.now();
      receivedMessages++;
      receivedBytes += ev.data.byteLength || 0;
      const incoming = new Uint8Array(ev.data);
      // The proxy sends clipboard/control packets as dedicated WebSocket
      // messages. Do not interpret arbitrary 0xFE bytes inside pixel data.
      if (incoming.length >= 6 && incoming[0] === 0xFE &&
          incoming[1] >= 1 && incoming[1] <= 5 &&
          (((incoming[2] << 24) | (incoming[3] << 16) | (incoming[4] << 8) | incoming[5]) >>> 0) === incoming.length - 6) {
        handleIncomingClipboard(incoming[1], incoming.subarray(6));
        return;
      }
      rx.push(incoming);
      try { processRfb(); }
      catch (e) { diagnostic('PARSER EXCEPTION', String(e)); triggerFrozenRecovery('parser exception'); }
    };

    const thisSocket = ws;
    ws.onclose = ev => {
      if (ws !== thisSocket) { diagnostic('IGNORED STALE SOCKET CLOSE'); return; }
      clearInterval(watchdogTimer);
      if (recoveryCloseTimer) { clearTimeout(recoveryCloseTimer); recoveryCloseTimer = null; }
      const prevState = state;
      const wasManual = manualDisconnect;
      diagnostic('SOCKET CLOSED', 'code=' + ev.code + ' clean=' + ev.wasClean +
        ' reason=' + ev.reason + ' cause=' + disconnectCause +
        ' durationMs=' + (wsOpenedAt ? Date.now() - wsOpenedAt : 0));
      ws = null;
      state = 'IDLE';
      if (updateRequestTimer !== null) { clearTimeout(updateRequestTimer); updateRequestTimer = null; }
      dirtyRegions = [];
      renderQueued = false;
      renderGeneration++;
      btnConnect.textContent = 'Connect';
      btnCad.disabled = true;
      btnSendClip.disabled = true;
      btnGetClip.disabled = true;
      fpsEl.textContent = '0 FPS';

      if (wasManual) {
        manualDisconnect = false;
        statusEl.textContent = lastErrorText || ('Disconnected (code ' + ev.code + ', state ' + prevState + ')');
      } else if (lastErrorText === 'Authentication failed' || lastErrorText.indexOf('VNC Error: Authentication failed') === 0) {
        statusEl.textContent = 'VNC authentication failed - check password and click Connect';
        diagnostic('AUTH FAILURE - AUTO RECONNECT PAUSED');
      } else {
        scheduleAutoReconnect(lastErrorText || ('Connection lost (' + ev.code + ')'));
      }
    };

    ws.onerror = () => {
      if (ws !== socketForThisAttempt) return;
      diagnostic('SOCKET ERROR', 'cause=' + disconnectCause);
      if (!manualDisconnect) statusEl.textContent = 'WebSocket error - will retry...';
    };
  }

  // One submit action for both clicking Connect and pressing Enter.
  // Do not attach a click handler to the submit button: a click also submits
  // the form, which previously started and immediately cancelled the socket.
  document.getElementById('loginForm').addEventListener('submit', e => {
    e.preventDefault();
    if (rememberPwdEl.checked) saveRememberedPassword();
    if (ws || reconnectTimer) {
      manualDisconnect = true;
      disconnectCause = 'manual-button';
      diagnostic('MANUAL DISCONNECT');
      clearReconnectTimers();
      btnConnect.textContent = 'Connect';
      statusEl.textContent = 'Disconnected';
      if (ws) { try { ws.close(); } catch (err) { } }
    } else {
      reconnectAttempt = 0;
      startConnection(false);
    }
  });

  window.addEventListener('pagehide', () => diagnostic('PAGE HIDE'));
  document.addEventListener('visibilitychange', () => {
    diagnostic('VISIBILITY CHANGE', 'newVisibility=' + document.visibilityState);
    if (document.visibilityState === 'visible' && !manualDisconnect && state === 'IDLE' && btnConnect.textContent === 'Disconnect') {
      reconnectAttempt = 0;
      startConnection(true);
    } else if (document.visibilityState === 'visible' && ws && ws.readyState === WebSocket.OPEN) {
      lastDataMs = Date.now();
      requestFramebufferUpdate(true);
    }
  });

  window.addEventListener('online', () => {
    if (!manualDisconnect && !ws && btnConnect.textContent === 'Disconnect') {
      reconnectAttempt = 0;
      startConnection(true);
    }
  });
})();
</script>
</body>
</html>";
        return html.Replace("__SCROLL_SPEED__", ConfiguredScrollSpeed.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture));
    }
}