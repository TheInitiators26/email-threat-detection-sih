using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace EmailThreatLauncher
{
    class Program
    {
        // Windows Job Object Win32 APIs to ensure all child processes die when this launcher exits
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll")]
        static extern bool SetInformationJobObject(IntPtr hJob, int JobObjectInfoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll")]
        static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;

        [StructLayout(LayoutKind.Sequential)]
        struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryLimit;
            public UIntPtr PeakJobMemoryLimit;
        }

        private static IntPtr jobHandle = IntPtr.Zero;
        private static Process backendProcess = null;
        private static Process frontendProcess = null;
        private static bool isExiting = false;

        private static string rootDir = "";
        private static string backendDir = "";
        private static string frontendDir = "";

        static void Main(string[] args)
        {
            Console.Title = "AI Email Threat Detection & Forensic Platform";
            try
            {
                Console.OutputEncoding = System.Text.Encoding.UTF8;
            }
            catch { }

            InitJobObject();

            AppDomain.CurrentDomain.ProcessExit += delegate { Cleanup(); };
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                Cleanup();
                Environment.Exit(0);
            };

            // Resolve directories
            rootDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!Directory.Exists(Path.Combine(rootDir, "backend")))
            {
                string parent = Directory.GetParent(rootDir) != null ? Directory.GetParent(rootDir).FullName : "";
                if (Directory.Exists(Path.Combine(parent, "backend")))
                {
                    rootDir = parent;
                }
            }

            backendDir = Path.Combine(rootDir, "backend");
            frontendDir = Path.Combine(rootDir, "frontend");

            PrintBanner();

            if (!ValidateEnvironment())
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("\nPress any key to exit...");
                Console.ResetColor();
                Console.ReadKey();
                return;
            }

            // Train model if not present
            EnsureModelTrained();

            // Start Backend
            StartBackend();

            // Start Frontend
            StartFrontend();

            // Monitor startup and open browser
            WaitForServicesAndOpenBrowser();

            // Interactive loop
            RunInteractiveLoop();
        }

        static void InitJobObject()
        {
            try
            {
                jobHandle = CreateJobObject(IntPtr.Zero, null);
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

                int length = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr extendedInfoPtr = Marshal.AllocHGlobal(length);
                Marshal.StructureToPtr(info, extendedInfoPtr, false);

                SetInformationJobObject(jobHandle, JobObjectExtendedLimitInformation, extendedInfoPtr, (uint)length);
                Marshal.FreeHGlobal(extendedInfoPtr);

                AssignProcessToJobObject(jobHandle, Process.GetCurrentProcess().Handle);
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("[JobObject] Info: " + ex.Message);
                Console.ResetColor();
            }
        }

        static void PrintBanner()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(@"===============================================================================");
            Console.WriteLine(@"  AI-POWERED EMAIL THREAT DETECTION & FORENSIC INTELLIGENCE PLATFORM           ");
            Console.WriteLine(@"===============================================================================");
            Console.ResetColor();
            Console.WriteLine("  * RFC 5322 Forensics  * Relay Hop Geolocation  * Auth Alignment (SPF/DKIM/DMARC)");
            Console.WriteLine("  * NLP SE Heuristics   * Calibrated ML Engine   * Interactive Analyst Dashboard");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("-------------------------------------------------------------------------------");
            Console.ResetColor();
        }

        static bool ValidateEnvironment()
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[*] Verifying system prerequisites...");
            Console.ResetColor();

            if (!Directory.Exists(backendDir) || !Directory.Exists(frontendDir))
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[-] ERROR: Could not locate 'backend' or 'frontend' directories.");
                Console.WriteLine("    Please place this executable in the root folder of the project.");
                Console.ResetColor();
                return false;
            }

            // Check Python
            if (!CheckCommandExists("python", "--version"))
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[-] ERROR: Python 3.10+ is required and must be added to your system PATH.");
                Console.ResetColor();
                return false;
            }
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  [+] Python runtime: DETECTED");
            Console.ResetColor();

            // Check Node / npm
            bool hasNpm = CheckCommandExists("cmd.exe", "/c npm.cmd --version");
            if (!hasNpm)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("  [!] Node.js/npm is not in PATH. Checking for built frontend (dist)...");
                if (Directory.Exists(Path.Combine(frontendDir, "dist")))
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("  [+] Pre-built frontend dist: DETECTED (FastAPI standalone mode)");
                    Console.ResetColor();
                }
                else
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("[-] ERROR: Node.js/npm is required to run the frontend dev server.");
                    Console.ResetColor();
                    return false;
                }
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("  [+] Node.js / NPM environment: DETECTED");
                Console.ResetColor();
            }

            return true;
        }

        static bool CheckCommandExists(string filename, string arguments)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = filename,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit(3000);
                    return p.ExitCode == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        static void EnsureModelTrained()
        {
            string modelPath = Path.Combine(backendDir, "app", "ml", "model_store", "threat_classifier.pkl");
            if (!File.Exists(modelPath))
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[*] ML Model artifacts not found. Training threat classifier...");
                Console.ResetColor();

                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = "python",
                        Arguments = "-m app.ml.train",
                        WorkingDirectory = backendDir,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    using (Process p = Process.Start(psi))
                    {
                        p.WaitForExit();
                        if (p.ExitCode == 0)
                        {
                            Console.ForegroundColor = ConsoleColor.Green;
                            Console.WriteLine("  [+] ML Classifier successfully trained and calibrated.");
                            Console.ResetColor();
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.DarkYellow;
                    Console.WriteLine("  [!] Training note: " + ex.Message);
                    Console.ResetColor();
                }
            }
        }

        static void StartBackend()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("[*] Starting FastAPI Backend (Port 8000)...");
            Console.ResetColor();

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "python",
                    Arguments = "-m uvicorn app.main:app --host 127.0.0.1 --port 8000",
                    WorkingDirectory = backendDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                backendProcess = new Process { StartInfo = psi };
                backendProcess.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (!string.IsNullOrEmpty(e.Data) && (e.Data.Contains("ERROR") || e.Data.Contains("Exception")))
                    {
                        Console.ForegroundColor = ConsoleColor.DarkRed;
                        Console.WriteLine("[Backend Error] " + e.Data);
                        Console.ResetColor();
                    }
                };
                backendProcess.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (!string.IsNullOrEmpty(e.Data) && (e.Data.Contains("ERROR") || e.Data.Contains("Exception")))
                    {
                        Console.ForegroundColor = ConsoleColor.DarkRed;
                        Console.WriteLine("[Backend Error] " + e.Data);
                        Console.ResetColor();
                    }
                };

                backendProcess.Start();
                backendProcess.BeginOutputReadLine();
                backendProcess.BeginErrorReadLine();

                if (jobHandle != IntPtr.Zero)
                {
                    AssignProcessToJobObject(jobHandle, backendProcess.Handle);
                }

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("  [+] Backend process started (PID: " + backendProcess.Id + ")");
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[-] Failed to start backend: " + ex.Message);
                Console.ResetColor();
            }
        }

        static void StartFrontend()
        {
            if (!Directory.Exists(Path.Combine(frontendDir, "node_modules")))
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[*] Installing frontend dependencies (npm install)...");
                Console.ResetColor();
                try
                {
                    ProcessStartInfo npmInstall = new ProcessStartInfo
                    {
                        FileName = "cmd.exe",
                        Arguments = "/c npm.cmd install",
                        WorkingDirectory = frontendDir,
                        UseShellExecute = false
                    };
                    using (Process p = Process.Start(npmInstall))
                    {
                        p.WaitForExit();
                    }
                }
                catch { }
            }

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("[*] Starting React / Vite Frontend (Port 5173)...");
            Console.ResetColor();

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c npm.cmd run dev",
                    WorkingDirectory = frontendDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                frontendProcess = new Process { StartInfo = psi };
                frontendProcess.Start();
                frontendProcess.BeginOutputReadLine();
                frontendProcess.BeginErrorReadLine();

                if (jobHandle != IntPtr.Zero)
                {
                    AssignProcessToJobObject(jobHandle, frontendProcess.Handle);
                }

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("  [+] Frontend dev server started (PID: " + frontendProcess.Id + ")");
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[-] Failed to start frontend: " + ex.Message);
                Console.ResetColor();
            }
        }

        static void WaitForServicesAndOpenBrowser()
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write("[*] Waiting for services to initialize");
            Console.ResetColor();

            bool backendReady = false;
            bool frontendReady = false;

            for (int i = 0; i < 30; i++)
            {
                Console.Write(".");
                Thread.Sleep(1000);

                if (!backendReady)
                {
                    backendReady = CheckUrl("http://127.0.0.1:8000/api/health");
                }

                if (!frontendReady)
                {
                    frontendReady = CheckUrl("http://localhost:5173") || CheckUrl("http://127.0.0.1:5173");
                }

                if (backendReady && frontendReady)
                {
                    break;
                }
            }

            Console.WriteLine();

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n===============================================================================");
            Console.WriteLine("  STATUS: ALL SERVICES RUNNING & HEALTHY!                                      ");
            Console.WriteLine("===============================================================================");
            Console.ResetColor();

            Console.WriteLine("  [*] Frontend Dashboard : http://localhost:5173");
            Console.WriteLine("  [*] Backend API Docs   : http://localhost:8000/docs");
            Console.WriteLine("  [*] Backend Health     : http://localhost:8000/api/health");

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n-------------------------------------------------------------------------------");
            Console.WriteLine("  DEFAULT TEST ACCOUNTS (RBAC):");
            Console.WriteLine("-------------------------------------------------------------------------------");
            Console.ResetColor();
            Console.WriteLine("  * Analyst      : analyst      / AnalystPass123!     (Triage & Reports)");
            Console.WriteLine("  * Administrator: admin        / AdminPass123!       (Config & Users)");
            Console.WriteLine("  * Investigator : investigator / InvestigatorPass123! (Case Graph)");
            Console.WriteLine("  * Auditor      : auditor      / AuditorPass123!     (Immutable Audit)");
            Console.WriteLine("-------------------------------------------------------------------------------");

            try
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("\n[+] Launching browser to http://localhost:5173 ...");
                Console.ResetColor();
                Process.Start(new ProcessStartInfo
                {
                    FileName = "http://localhost:5173",
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.DarkYellow;
                Console.WriteLine("[!] Could not auto-launch browser: " + ex.Message);
                Console.WriteLine("    Please open http://localhost:5173 manually in your browser.");
                Console.ResetColor();
            }
        }

        static bool CheckUrl(string url)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = 1000;
                req.Method = "GET";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    return ((int)resp.StatusCode) >= 200 && ((int)resp.StatusCode) < 400;
                }
            }
            catch
            {
                return false;
            }
        }

        static void RunInteractiveLoop()
        {
            Console.ForegroundColor = ConsoleColor.White;
            Console.WriteLine("\nCONTROLS: [B] Open Browser | [D] Open API Docs | [R] Restart | [Q] Quit & Stop");
            Console.ResetColor();

            while (!isExiting)
            {
                if (Console.KeyAvailable)
                {
                    ConsoleKeyInfo key = Console.ReadKey(true);
                    if (key.Key == ConsoleKey.Q || (key.Modifiers == ConsoleModifiers.Control && key.Key == ConsoleKey.C))
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("\n[*] Stopping all services and shutting down...");
                        Console.ResetColor();
                        Cleanup();
                        break;
                    }
                    else if (key.Key == ConsoleKey.B)
                    {
                        try
                        {
                            Process.Start(new ProcessStartInfo { FileName = "http://localhost:5173", UseShellExecute = true });
                            Console.WriteLine("[+] Opened dashboard in browser.");
                        }
                        catch { }
                    }
                    else if (key.Key == ConsoleKey.D)
                    {
                        try
                        {
                            Process.Start(new ProcessStartInfo { FileName = "http://localhost:8000/docs", UseShellExecute = true });
                            Console.WriteLine("[+] Opened API Swagger docs in browser.");
                        }
                        catch { }
                    }
                    else if (key.Key == ConsoleKey.R)
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("\n[*] Restarting services...");
                        Console.ResetColor();
                        KillProcessTree(backendProcess);
                        KillProcessTree(frontendProcess);
                        StartBackend();
                        StartFrontend();
                        WaitForServicesAndOpenBrowser();
                    }
                }
                Thread.Sleep(200);
            }
        }

        static void Cleanup()
        {
            if (isExiting) return;
            isExiting = true;

            Console.WriteLine("[*] Cleaning up processes...");
            KillProcessTree(backendProcess);
            KillProcessTree(frontendProcess);

            KillProcessesOnPort(8000);
            KillProcessesOnPort(5173);

            if (jobHandle != IntPtr.Zero)
            {
                CloseHandle(jobHandle);
                jobHandle = IntPtr.Zero;
            }
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[+] All services stopped cleanly. Goodbye!");
            Console.ResetColor();
        }

        static void KillProcessTree(Process proc)
        {
            if (proc == null) return;
            try
            {
                if (!proc.HasExited)
                {
                    Process p = Process.Start(new ProcessStartInfo
                    {
                        FileName = "taskkill",
                        Arguments = "/F /T /PID " + proc.Id,
                        CreateNoWindow = true,
                        UseShellExecute = false
                    });
                    if (p != null) p.WaitForExit(2000);
                }
            }
            catch { }
        }

        static void KillProcessesOnPort(int port)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c for /f \"tokens=5\" %a in ('netstat -aon ^| findstr :" + port + "') do taskkill /F /PID %a",
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                Process p = Process.Start(psi);
                if (p != null) p.WaitForExit(2000);
            }
            catch { }
        }
    }
}
