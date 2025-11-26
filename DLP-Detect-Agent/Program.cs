using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Net;
using System.IO;
using System.Text.Json;

namespace DLP_Detect_Agent
{
    class Program
    {
        private static LowLevelKeyboardProc _proc = HookCallback;
        private static IntPtr _hookId = IntPtr.Zero;

        private static string _currentUrl = string.Empty;
        private static string _currentTitle = string.Empty;
        private static readonly object _contextLock = new object();

        private static void UpdateContext(string url, string title)
        {
            lock (_contextLock)
            {
                _currentUrl = url;
                _currentTitle = title;
            }
        }

        private static (string Url, string Title) GetContext()
        {
            lock (_contextLock)
            {
                return (_currentUrl, _currentTitle);
            }
        }
        
        static void Main(string[] args)
        {
            StartHttpServer();
            
            _hookId = SetHook(_proc);
            Console.WriteLine("DLP Agent PoC running.");
            Console.WriteLine("Close this window or press Ctrl+C to exit.");
            Console.WriteLine();

            MSG msg;
            while (GetMessage(out msg, IntPtr.Zero, 0, 0))
            {
                TranslateMessage(ref msg);
                DispatchMessage(ref msg);
            }

            UnhookWindowsHookEx(_hookId);
        }

        private static void StartHttpServer()
        {
            Task.Run(async () =>
            {
                try
                {
                    var listener = new HttpListener();
                    listener.Prefixes.Add("http://127.0.0.1:5005/");
                    listener.Start();
                    Console.WriteLine("HTTP listener started on http://127.0.0.1:5005/");

                    while (true)
                    {
                        var context = await listener.GetContextAsync();

                        try
                        {
                            var request = context.Request;
                            var response = context.Response;

                            //Prevent CORS issues
                            response.AppendHeader("Access-Control-Allow-Origin", "*");
                            response.AppendHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
                            response.AppendHeader("Access-Control-Allow-Headers", "Content-Type");

                            if (request.HttpMethod == "OPTIONS")
                            {
                                response.StatusCode = 200;
                                response.Close();
                                continue;
                            }

                            if (request.HttpMethod == "POST" &&
                                request.Url != null &&
                                request.Url.AbsolutePath.Equals("/update-url", StringComparison.OrdinalIgnoreCase))
                            {
                                string body;
                                using (var reader = new StreamReader(request.InputStream, request.ContentEncoding))
                                {
                                    body = await reader.ReadToEndAsync();
                                }

                                try
                                {
                                    using var doc = JsonDocument.Parse(body);
                                    
                                    string newUrl = "";
                                    string newTitle = "";

                                    if (doc.RootElement.TryGetProperty("url", out var urlProp))
                                        newUrl = urlProp.GetString() ?? string.Empty;

                                    if (doc.RootElement.TryGetProperty("title", out var titleProp))
                                        newTitle = titleProp.GetString() ?? string.Empty;

                                    UpdateContext(newUrl, newTitle);
                                }
                                catch (Exception ex)
                                {
                                    Console.WriteLine($"[HTTP] JSON parse error: {ex.Message}");
                                }

                                response.StatusCode = 200;
                                byte[] buffer = Encoding.UTF8.GetBytes("OK");
                                await response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                                response.Close();
                            }
                            else
                            {
                                response.StatusCode = 404;
                                response.Close();
                            }
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine($"[HTTP] Request handling error: {ex.Message}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[HTTP] Listener error (Run as Admin?): {ex.Message}");
                }
            });
        }

        private static IntPtr SetHook(LowLevelKeyboardProc proc)
        {
            using (Process curProcess = Process.GetCurrentProcess())
            using (ProcessModule curModule = curProcess.MainModule!)
            {
                return SetWindowsHookEx(WH_KEYBOARD_LL, proc,
                    GetModuleHandle(curModule.ModuleName), 0);
            }
        }

        private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

        private static IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0 && wParam == (IntPtr)WM_KEYDOWN)
            {
                int vkCode = Marshal.ReadInt32(lParam);

                if (vkCode == 0x56 && IsCtrlDown())
                {
                    Task.Run(HandlePaste);
                }

                if (vkCode == 0x2D && IsShiftDown())
                {
                    Task.Run(HandlePaste);
                }
            }

            return CallNextHookEx(_hookId, nCode, wParam, lParam);
        }

        private static bool IsCtrlDown()
        {
            short state = GetAsyncKeyState(VK_CONTROL);
            return (state & 0x8000) != 0;
        }

        private static bool IsShiftDown()
        {
            short state = GetAsyncKeyState(VK_SHIFT);
            return (state & 0x8000) != 0;
        }

        private static void HandlePaste()
        {
            try
            {
                Thread.Sleep(100); 

                string clipboardText = ReadClipboardText();
                if (string.IsNullOrEmpty(clipboardText)) return;

                IntPtr hwnd = GetForegroundWindow();
                if (hwnd == IntPtr.Zero)
                {
                    Console.WriteLine("[Paste] No foreground window.");
                    return;
                }

                string windowTitle = GetWindowTitle(hwnd);

                uint pid;
                GetWindowThreadProcessId(hwnd, out pid);

                string processPath = "<unknown>";
                string processName = "<unknown>";

                try
                {
                    using (var proc = Process.GetProcessById((int)pid))
                    {
                        processName = proc.ProcessName;
                        processPath = GetProcessPath(proc);
                    }
                }
                catch { }

                var (url, pageTitle) = GetContext();
                
                var dlpResult = DlpEngine.Analyze(url);

                //SIEM LOGGING 
                if (dlpResult.TargetIsAiDomain)
                {
                    EventLogger.LogIncident(dlpResult, processName, windowTitle, url, pageTitle, clipboardText);
                }
                
                //optional console output, can be removed in production
                Console.WriteLine("=== PASTE EVENT ===");
                Console.WriteLine($"Time UTC   : {DateTime.UtcNow:O}");
                Console.WriteLine($"Process    : {processName}");
                Console.WriteLine($"Path       : {processPath}");
                Console.WriteLine($"Window     : {windowTitle}");
                Console.WriteLine($"Browser Tab: {pageTitle}");
                Console.WriteLine($"URL        : {url}");
                Console.WriteLine($"DLP        : TargetIsAiDomain={dlpResult.TargetIsAiDomain}");
                Console.WriteLine("Clipboard  :");
                Console.WriteLine(string.IsNullOrEmpty(clipboardText)
                    ? "  <empty, non-text, or unreadable>"
                    : "  " + Truncate(clipboardText, 300));
                Console.WriteLine("===================");
                Console.WriteLine();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[HandlePaste] Error: {ex}");
            }
        }

        private static string Truncate(string text, int max)
        {
            //prevent very long clipboard contents from flooding the console
            if (text.Length <= max) return text;
            return text.Substring(0, max) + $"... [truncated, len={text.Length}]";
        }

        private static string GetWindowTitle(IntPtr hwnd)
        {
            int length = GetWindowTextLength(hwnd);
            if (length <= 0) return string.Empty;

            var sb = new StringBuilder(length + 1);
            GetWindowText(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }

        private static string GetProcessPath(Process proc)
        {
            try
            {
                return proc.MainModule!.FileName;
            }
            catch
            {
                var buffer = new StringBuilder(1024);
                int size = buffer.Capacity;
                if (QueryFullProcessImageName(proc.Handle, 0, buffer, ref size))
                {
                    return buffer.ToString();
                }
            }

            return "<unknown>";
        }

        private const uint CF_UNICODETEXT = 13;

        [DllImport("user32.dll")]
        private static extern bool IsClipboardFormatAvailable(uint format);

        [DllImport("user32.dll")]
        private static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll")]
        private static extern bool CloseClipboard();

        [DllImport("user32.dll")]
        private static extern IntPtr GetClipboardData(uint uFormat);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalLock(IntPtr hMem);

        [DllImport("kernel32.dll")]
        private static extern bool GlobalUnlock(IntPtr hMem);

        private static string ReadClipboardText()
        {
            try
            {
                if (!IsClipboardFormatAvailable(CF_UNICODETEXT))
                    return string.Empty;

                for (int i = 0; i < 5; i++) 
                {
                    if (OpenClipboard(IntPtr.Zero)) break;
                    Thread.Sleep(10);
                    if (i == 4) return "<Clipboard locked by another process>";
                }

                IntPtr handle = GetClipboardData(CF_UNICODETEXT);
                if (handle == IntPtr.Zero)
                {
                    CloseClipboard();
                    return string.Empty;
                }

                IntPtr pointer = GlobalLock(handle);
                if (pointer == IntPtr.Zero)
                {
                    CloseClipboard();
                    return "<GlobalLock failed>";
                }

                string data = Marshal.PtrToStringUni(pointer) ?? string.Empty;

                GlobalUnlock(handle);
                CloseClipboard();

                return data;
            }
            catch (Exception ex)
            {
                return $"<Clipboard read failed: {ex.Message}>";
            }
        }

        //pinvoke declarations

        private const int WH_KEYBOARD_LL = 13;
        private const int WM_KEYDOWN = 0x0100;

        private const int VK_CONTROL = 0x11;
        private const int VK_SHIFT = 0x10;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetWindowsHookEx(int idHook,
            LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UnhookWindowsHookEx(IntPtr hhk);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode,
            IntPtr wParam, IntPtr lParam);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern int GetWindowTextLength(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool QueryFullProcessImageName(
            IntPtr hProcess,
            int dwFlags,
            StringBuilder lpExeName,
            ref int lpdwSize);

        [StructLayout(LayoutKind.Sequential)]
        public struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public POINT pt;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT
        {
            public int x;
            public int y;
        }

        [DllImport("user32.dll")]
        public static extern bool GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        public static extern bool TranslateMessage([In] ref MSG lpMsg);

        [DllImport("user32.dll")]
        public static extern IntPtr DispatchMessage([In] ref MSG lpMsg);
    }
}