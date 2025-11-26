using System;
using System.Diagnostics;
using System.Text.Json;
namespace DLP_Detect_Agent;

public class EventLogger
{
    private const string SourceName = "DLP-Agent";
    private const string LogName = "Application";
    
    public static void LogIncident(DlpResult result, string processName, string windowTitle, string url, string pageTitle, string content)
    {
        var safeContent = string.Empty;
        if (!string.IsNullOrEmpty(content))
        {
            safeContent = content.Length > 10000 
                ? content.Substring(0, 10000) + "... [TRUNCATED FOR LOG SIZE]" 
                : content;
        }

        
        //Create a structured object (SIEMs love JSON)
        var logEntry = new
        {
            EventType = "DLP_VIOLATION",
            Timestamp = DateTime.UtcNow,
            Hostname = Environment.MachineName,
            User = Environment.UserName,
            Process = processName,
            WindowTitle = windowTitle,
            Url = url,
            PageTitle = pageTitle,
            TargetIsAi = result.TargetIsAiDomain,
            Content = safeContent
        };

        var jsonPayload = JsonSerializer.Serialize(logEntry);

        //Write to Windows Event Log
        try
        {
            // Ensure the Source exists (Requires Admin rights the first time it runs)
            if (!EventLog.SourceExists(SourceName))
            {
                EventLog.CreateEventSource(SourceName, LogName);
            }

            // Event ID 1001 = DLP Violation
            EventLog.WriteEntry(SourceName, jsonPayload, EventLogEntryType.Warning, 1001);
                
            Console.WriteLine("[SIEM] Event written to Windows Event Log.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[SIEM] Failed to write log: {ex.Message}");
        }
    }
}