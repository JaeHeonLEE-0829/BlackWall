// BlackWall in-place one-click installer (Phase 4, Task 4-5).
//
// This tiny WinExe carries the MSI as an embedded resource (`/resource:<msi>,BlackWall.msi`)
// and swaps the installed BlackWall for the new version WITHOUT a reboot, keeping all data
// in %ProgramData%\BlackWall (allowlist.json, config.json, intel, Quarantine, ...).
//
// Order of operations (each step is logged to %ProgramData%\BlackWall\Staging\inplace\
// inplace-install.log):
//
//   1. Self-elevate (ShellExecuteW "runas") when not run as administrator.
//   2. Extract the embedded MSI to %ProgramData%\BlackWall\Staging\inplace\.
//   3. Release everything that holds a binary open, in dependency order:
//        a. close blackwall-tray.exe politely (CloseMainWindow = WM_CLOSE, which the tray
//           turns into an exit request), wait 5 s, then terminate it if it is still alive;
//        b. `fltmc unload BlackWallFlt` (best effort: not loaded = not an error; a loaded
//           minifilter that is still attached would make the service stop wait forever);
//        c. `sc stop BlackWall` and wait until the SCM reports STOPPED (the service resumes
//           what it froze on shutdown).
//   4. msiexec /i <msi> /qn /norestart /l*v <log> REBOOT=ReallySuppress REBOOTPROMPT=Suppress
//      MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus
//      Exit codes 0, 3010 and 1641 are accepted as success - nothing REBOOTS here.
//   5. `sc start BlackWall` and wait for RUNNING.
//   6. Relaunch the tray in the logged-in user's session: `explorer.exe "<install>\blackwall-tray.exe"`
//      (explorer.exe of the user's session starts the tray unelevated, unlike a direct start
//      from this elevated process).
//   7. Delete the extracted MSI (the log stays), show a message box unless `--quiet`.
//
// If msiexec fails, the log path is shown and the previous service is started again so the
// user is never left with protection off. Exit codes: 0 ok, 1 install failed, 2 elevation
// refused, 3 embedded MSI missing / extraction failed.
//
// Compiled by installer\build-exe.ps1 with the csc.exe that ships with .NET Framework 4.x
// (C# 5 syntax only: no string interpolation, no nameof, no null-conditional operator).

using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace BlackWallInplace
{
    internal static class Program
    {
        private const string ResourceName = "BlackWall.msi";
        private const string ServiceName = "BlackWall";
        private const string DriverName = "BlackWallFlt";
        private const string TrayProcessName = "blackwall-tray";

        private static string _logPath = "";
        private static bool _quiet = false;

        private static void Log(string message)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + message;
            Console.WriteLine("[inplace] " + message);
            try
            {
                if (_logPath.Length > 0)
                {
                    File.AppendAllText(_logPath, line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch
            {
                // Logging must never abort the install.
            }
        }

        private static void Show(string text, int icon)
        {
            if (_quiet)
            {
                return;
            }
            try
            {
                Native.MessageBoxW(IntPtr.Zero, text, "BlackWall", (uint)icon);
            }
            catch
            {
            }
        }

        private static bool IsAdministrator()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        private static void Elevate()
        {
            string exe = Assembly.GetExecutingAssembly().Location;
            string arguments = _quiet ? "--quiet" : "";
            IntPtr result = Native.ShellExecuteW(IntPtr.Zero, "runas", exe, arguments, null, 1);
            // ShellExecuteW returns a value > 32 on success; 5 = access denied (UAC cancelled).
            if (result.ToInt64() <= 32)
            {
                Show("BlackWall setup needs administrator rights.\r\nPlease run it again and accept the UAC prompt.", 0x10);
            }
        }

        private static int RunTool(string fileName, string arguments, int timeoutMs, out string output)
        {
            StringBuilder builder = new StringBuilder();
            try
            {
                ProcessStartInfo info = new ProcessStartInfo();
                info.FileName = fileName;
                info.Arguments = arguments;
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                using (Process process = new Process())
                {
                    process.StartInfo = info;
                    process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (builder)
                            {
                                builder.AppendLine(e.Data);
                            }
                        }
                    };
                    process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (builder)
                            {
                                builder.AppendLine(e.Data);
                            }
                        }
                    };
                    process.Start();
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();
                    if (!process.WaitForExit(timeoutMs))
                    {
                        try
                        {
                            process.Kill();
                        }
                        catch
                        {
                        }
                        output = builder.ToString();
                        return -1;
                    }
                    process.WaitForExit();
                    output = builder.ToString();
                    return process.ExitCode;
                }
            }
            catch (Exception ex)
            {
                output = builder.ToString() + " " + ex.Message;
                return -2;
            }
        }

        private static bool ServiceStateContains(string state, out string output)
        {
            int code = RunTool("sc.exe", "query " + ServiceName, 15000, out output);
            if (code != 0)
            {
                return false;
            }
            return output.IndexOf(state, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool WaitForServiceState(string state, int timeoutMs)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMs)
            {
                string output;
                if (ServiceStateContains(state, out output))
                {
                    return true;
                }
                Thread.Sleep(500);
            }
            return false;
        }

        private static void StopTray()
        {
            try
            {
                Process[] trays = Process.GetProcessesByName(TrayProcessName);
                if (trays.Length == 0)
                {
                    Log("tray: not running");
                    return;
                }
                foreach (Process tray in trays)
                {
                    Log("tray: asking pid " + tray.Id.ToString() + " to close (WM_CLOSE)");
                    try
                    {
                        tray.CloseMainWindow();
                    }
                    catch
                    {
                    }
                }
                Stopwatch watch = Stopwatch.StartNew();
                bool allGone = false;
                while (watch.ElapsedMilliseconds < 5000 && !allGone)
                {
                    allGone = true;
                    foreach (Process tray in trays)
                    {
                        try
                        {
                            if (!tray.HasExited)
                            {
                                allGone = false;
                            }
                        }
                        catch
                        {
                        }
                    }
                    if (!allGone)
                    {
                        Thread.Sleep(200);
                    }
                }
                foreach (Process tray in trays)
                {
                    try
                    {
                        if (!tray.HasExited)
                        {
                            Log("tray: pid " + tray.Id.ToString() + " did not exit in 5 s, terminating the stateless UI");
                            tray.Kill();
                            tray.WaitForExit(3000);
                        }
                    }
                    catch
                    {
                    }
                }
            }
            catch (Exception ex)
            {
                Log("tray: stop error " + ex.Message);
            }
        }

        private static void UnloadDriver()
        {
            string output;
            int code = RunTool("fltmc.exe", "unload " + DriverName, 15000, out output);
            Log("fltmc unload " + DriverName + " exit=" + code.ToString() + " " + output.Trim());
        }

        private static void StopService()
        {
            string output;
            int code = RunTool("sc.exe", "stop " + ServiceName, 30000, out output);
            Log("sc stop " + ServiceName + " exit=" + code.ToString() + " " + output.Trim());
            if (WaitForServiceState("STOPPED", 30000))
            {
                Log("service: STOPPED");
            }
            else
            {
                Log("service: did not report STOPPED within 30 s (continuing: msiexec will report if it is still busy)");
            }
        }

        private static void StartService()
        {
            string output;
            int code = RunTool("sc.exe", "start " + ServiceName, 30000, out output);
            Log("sc start " + ServiceName + " exit=" + code.ToString() + " " + output.Trim());
            if (WaitForServiceState("RUNNING", 20000))
            {
                Log("service: RUNNING");
            }
            else
            {
                Log("service: did not report RUNNING within 20 s");
            }
        }

        private static void StartTray(string installDir)
        {
            string trayPath = Path.Combine(installDir, "blackwall-tray.exe");
            if (!File.Exists(trayPath))
            {
                Log("tray: " + trayPath + " not found after install");
                return;
            }
            try
            {
                // explorer.exe (running as the logged-in user, unelevated) starts the tray in
                // that user's session instead of this elevated one.
                ProcessStartInfo info = new ProcessStartInfo();
                info.FileName = "explorer.exe";
                info.Arguments = "\"" + trayPath + "\"";
                info.UseShellExecute = true;
                Process.Start(info);
                Log("tray: relaunched via explorer.exe");
            }
            catch (Exception ex)
            {
                Log("tray: relaunch failed " + ex.Message);
            }
        }

        private static string ExtractMsi(string stagingDir)
        {
            string msiPath = Path.Combine(stagingDir, "BlackWall-Setup-x64.msi");
            Assembly assembly = Assembly.GetExecutingAssembly();
            using (Stream stream = assembly.GetManifestResourceStream(ResourceName))
            {
                if (stream == null)
                {
                    return null;
                }
                using (FileStream file = new FileStream(msiPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    byte[] buffer = new byte[81920];
                    int read;
                    while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        file.Write(buffer, 0, read);
                    }
                }
            }
            return msiPath;
        }

        private static int Main(string[] args)
        {
            foreach (string arg in args)
            {
                if (string.Equals(arg, "--quiet", StringComparison.OrdinalIgnoreCase))
                {
                    _quiet = true;
                }
            }

            if (!IsAdministrator())
            {
                Elevate();
                return 0;
            }

            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string installDir = Path.Combine(programFiles, "BlackWall");
            string stagingDir = Path.Combine(Path.Combine(programData, "BlackWall"), "Staging");
            stagingDir = Path.Combine(stagingDir, "inplace");

            try
            {
                Directory.CreateDirectory(stagingDir);
            }
            catch (Exception ex)
            {
                Show("Cannot create the staging folder:\r\n" + stagingDir + "\r\n" + ex.Message, 0x10);
                return 3;
            }

            _logPath = Path.Combine(stagingDir, "inplace-install.log");
            Log("=== BlackWall in-place upgrade started (data folder kept: " + Path.Combine(programData, "BlackWall") + ") ===");

            string msiPath;
            try
            {
                msiPath = ExtractMsi(stagingDir);
            }
            catch (Exception ex)
            {
                Log("extract failed: " + ex.Message);
                Show("BlackWall setup could not unpack its installer:\r\n" + ex.Message, 0x10);
                return 3;
            }
            if (msiPath == null)
            {
                Log("embedded resource BlackWall.msi not found");
                Show("BlackWall setup is incomplete (embedded installer missing).", 0x10);
                return 3;
            }
            Log("msi extracted: " + msiPath);

            // 3. Release the binaries in dependency order: tray -> minifilter -> service.
            StopTray();
            UnloadDriver();
            StopService();

            // 4. msiexec: silent, never reboots, never asks.
            string msiexecLog = Path.Combine(stagingDir, "inplace-msiexec.log");
            string msiArgs = string.Format(
                "/i \"{0}\" /qn /norestart /l*v \"{1}\" REBOOT=ReallySuppress REBOOTPROMPT=Suppress MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus",
                msiPath,
                msiexecLog);
            string msiOutput;
            Log("msiexec " + msiArgs);
            int msiExit = RunTool("msiexec.exe", msiArgs, 900000, out msiOutput);
            Log("msiexec exit=" + msiExit.ToString());

            if (msiExit != 0 && msiExit != 3010 && msiExit != 1641)
            {
                Log("msiexec FAILED exit=" + msiExit.ToString());
                // Leave protection running: start the previous service again.
                StartService();
                StartTray(installDir);
                Show(
                    "BlackWall could not be updated (msiexec exit code " + msiExit.ToString() + ").\r\nThe previous version was restarted; the installer wrote a log:\r\n" + msiexecLog,
                    0x10);
                return 1;
            }
            if (msiExit == 3010 || msiExit == 1641)
            {
                // Should not happen with REBOOT=ReallySuppress and everything stopped first,
                // but if a component reported it we still do NOT reboot.
                Log("msiexec reported a reboot-required code (" + msiExit.ToString() + "); ignoring it (no reboot, files were swapped in place)");
            }

            // 5. Start the installed service again (ServiceControl Start="install" normally
            //    did this already; sc start is idempotent and reports 1056 if already running).
            string startOutput;
            int startCode = RunTool("sc.exe", "start " + ServiceName, 30000, out startOutput);
            Log("post-install sc start exit=" + startCode.ToString() + " " + startOutput.Trim());
            if (!WaitForServiceState("RUNNING", 20000))
            {
                Log("service: still not RUNNING after the install");
            }
            else
            {
                Log("service: RUNNING");
            }

            // 6. Bring the tray back for the logged-in user.
            StartTray(installDir);

            // 7. Remove the extracted MSI; keep the log for support.
            try
            {
                File.Delete(msiPath);
            }
            catch
            {
            }
            Log("=== BlackWall in-place upgrade finished; no reboot was performed ===");
            Show("BlackWall has been updated in place. No restart was needed.\r\n\r\nLog: " + _logPath, 0x40);
            return 0;
        }
    }

    internal static class Native
    {
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        internal static extern int MessageBoxW(IntPtr hwnd, string text, string caption, uint type);

        [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr ShellExecuteW(IntPtr hwnd, string verb, string file, string parameters, string directory, int showCmd);
    }
}
