using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

// Minimal standalone updater. No TCP listeners, GUI, VNC, or WebVNC code.
class WebVncUpdater
{
    static int Main(string[] args)
    {
        if (args.Length != 3) return 2;
        string target = null;
        try
        {
            int pid = int.Parse(args[0]);
            target = Encoding.Unicode.GetString(Convert.FromBase64String(args[1]));
            string cmdLine = Encoding.Unicode.GetString(Convert.FromBase64String(args[2]));
            string dir = Path.GetDirectoryName(target);
            string staged = Path.Combine(dir, "WebVncProxyAllInOne.new");
            string backup = target + ".bak";
            try
            {
                using (Process old = Process.GetProcessById(pid))
                {
                    if (!old.WaitForExit(30000)) throw new IOException("Old server did not exit");
                }
            }
            catch (ArgumentException) { } // Already exited.
            if (!File.Exists(target) || !File.Exists(staged))
                throw new FileNotFoundException("Original or staged executable missing");
            AssemblyName.GetAssemblyName(staged);
            if (File.Exists(backup)) File.Delete(backup);
            File.Replace(staged, target, backup);
            Thread.Sleep(2000);
            ProcessStartInfo psi = new ProcessStartInfo(target, cmdLine);
            psi.WorkingDirectory = dir;
            psi.UseShellExecute = true;
            if (Process.Start(psi) == null) throw new IOException("Failed to launch new server");
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }
}
