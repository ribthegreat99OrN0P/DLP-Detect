# DLP-Detect

## Overview

DLP-Detect is a lightweight data loss prevention tool that logs clipboard pastes into AI chatbots. The browser extension captures paste events in web pages and notifies a local Windows agent, which records each paste as an event in the Windows Event Log for auditing and review. 

## How It Works

The system consists of two main components:

1. **Browser Extension**: Runs in Firefox and Chrome, intercepting clipboard events and communicating with the local agent.
2. **DLP Agent**: A Windows service that processes paste events and writes them to the Event Log.

When data is pasted into AI chatbots via clipboard, the extension sends the data to the agent, which logs the event.

## Features

- Real-time clipboard monitoring
- Windows Event Log integration
- Support for Firefox and Chrome
- Logs clipboard pastes to AI chatbots
- Lightweight and efficient

## Installation

### Browser Extension

1. For Firefox:
   - Open Firefox and go to `about:debugging#/runtime/this-firefox`
   - Click "Load Temporary Add-on"
   - Select the `manifest.json` file from the `DLP-Extension` folder

2. For Chrome:
   - Open Chrome and go to `chrome://extensions/`
   - Enable "Developer mode" in the top right
   - Click "Load unpacked"
   - Select the `DLP-Extension` folder

### DLP Agent

1. Build the project using Visual Studio or the .NET CLI:
   ```
   dotnet build DLP-Detect-Agent/DLP-Detect-Agent.csproj
   ```

2. Run the agent as administrator the first time to create the event source:
   - Right-click on the executable and select "Run as administrator"
   - This allows the agent to register with the Windows Event Log
   - Note: Administrator privileges are only required the first time. You can run it normally afterward.

3. For production use, install it as a Windows service using tools like NSSM or sc.exe.

## Usage

Once installed, the extension will automatically start monitoring clipboard activities. The agent will log events to the Windows Event Viewer under the "DLP-Detect" source.

Check the Event Viewer for logs:
- Go to Windows Event Viewer
- Navigate to Windows Logs > Application
- Look for events from source "DLP-Detect"

## Requirements

- Windows 10 or later
- .NET 8.0 runtime
- Firefox or Chrome browser
 
## Considerations

This is an example implementation and is not ready for production use. Use the following as guidance when evaluating or adapting the project:

- **Not a classifier:** The tool does not detect or classify sensitive data — it only logs clipboard paste events into sites identified as AI chatbots.
- **Privacy & compliance:** Logged paste events may contain user data. Confirm legal, privacy, and policy requirements before deploying in any environment.
- **Deployment:** For production use you should sign the extension, harden the agent, run it as a properly installed Windows service, and secure any communication channels.
- **Testing:** Test thoroughly in a controlled environment and review Event Log retention and access controls before wider rollout.

