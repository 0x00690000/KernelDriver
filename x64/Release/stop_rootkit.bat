REM Stop the service first
sc stop Rootkit

REM Delete the old service
sc delete Rootkit

REM Killing the Process
taskkill /f /im UM.exe