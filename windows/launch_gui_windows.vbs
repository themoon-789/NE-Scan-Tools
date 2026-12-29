' Launch NE_Scan Desktop Web UI silently on Windows (no black CMD window)
Set fso = CreateObject("Scripting.FileSystemObject")
winDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoRoot = fso.GetParentFolderName(winDir)
coreDir = fso.BuildPath(repoRoot, "main-all-os")
Set shell = CreateObject("WScript.Shell")
shell.CurrentDirectory = coreDir
shell.Run "pythonw app_launcher.py", 0, False
