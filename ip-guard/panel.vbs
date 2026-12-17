Option Explicit
Dim fso, sh, dir, cmd, extra, i, style
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
Set sh = CreateObject("WScript.Shell")
extra = ""
style = 1
For i = 0 To WScript.Arguments.Count - 1
  extra = extra & " " & WScript.Arguments(i)
  If LCase(WScript.Arguments(i)) = "-tray" Then style = 0
Next
cmd = "powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & dir & "\dashboard.ps1""" & extra
sh.Run cmd, style, False
