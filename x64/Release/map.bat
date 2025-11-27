REM Stop the service first
sc stop Rootkit

REM Delete the old service
sc delete Rootkit

REM Wait a moment for Windows to process the deletion
timeout /t 2

REM Create the service with the correct FULL path
sc create Rootkit type= kernel binPath= "C:\Users\Julian\Desktop\VS\KMDF-Driver\x64\Release\km.sys"

REM Start the service
sc start Rootkit

REM Check status
sc query Rootkit