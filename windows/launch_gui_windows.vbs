' Launch NE_Scan Standalone Native Desktop App silently on Windows (no black CMD window)
Set fso = CreateObject("Scripting.FileSystemObject")
winDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoRoot = fso.GetParentFolderName(winDir)
coreDir = fso.BuildPath(repoRoot, "main-all-os")
Set shell = CreateObject("WScript.Shell")
shell.CurrentDirectory = coreDir

On Error Resume Next
Err.Clear
shell.Run "pythonw app_launcher.py", 0, False
If Err.Number <> 0 Then
    Err.Clear
    shell.Run "pyw -3 app_launcher.py", 0, False
    If Err.Number <> 0 Then
        Err.Clear
        shell.Run "pyw app_launcher.py", 0, False
    End If
End If
If Err.Number <> 0 Then
    MsgBox "Python launcher (pythonw / pyw) was not found in PATH." & vbCrLf & _
           "Please install Python 3.11+ from https://www.python.org/ or run windows\launch_windows.bat.", _
           vbCritical, "NE_Scan"
End If
On Error GoTo 0
