@echo off
echo [%date% %time%] Starting SSH setup >> C:\Users\smahg\setup_log.txt

:: Install OpenSSH Server
echo Installing OpenSSH Server... >> C:\Users\smahg\setup_log.txt
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0" >> C:\Users\smahg\setup_log.txt 2>&1
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt

:: Generate host keys
echo Generating host keys... >> C:\Users\smahg\setup_log.txt
C:\Windows\System32\OpenSSH\ssh-keygen.exe -A >> C:\Users\smahg\setup_log.txt 2>&1
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt
dir C:\ProgramData\ssh\ >> C:\Users\smahg\setup_log.txt 2>&1

:: Write sshd_config
echo Writing sshd_config... >> C:\Users\smahg\setup_log.txt
(
echo Port 22
echo PubkeyAuthentication yes
echo PasswordAuthentication yes
echo PermitRootLogin no
echo HostKey __PROGRAMDATA__/ssh/ssh_host_rsa_key
echo HostKey __PROGRAMDATA__/ssh/ssh_host_ecdsa_key
echo HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key
echo AuthorizedKeysFile __USERPROFILE__/.ssh/authorized_keys
echo ChallengeResponseAuthentication no
echo UsePAM yes
echo PrintMotd no
echo Subsystem sftp __PROGRAMFILES__/OpenSSH/sftp-server.exe
) > C:\ProgramData\ssh\sshd_config
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt

:: Setup authorized_keys
if not exist "C:\Users\smahg\.ssh" mkdir "C:\Users\smahg\.ssh"
echo ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF+ipttO0FUcKDzkU74e/OmYVBs0gKkcbajCw0wbVugj smahg-sandbox@smahg-xdr > "C:\Users\smahg\.ssh\authorized_keys"
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt

:: Create and start sshd service
sc stop sshd >> C:\Users\smahg\setup_log.txt 2>&1
sc delete sshd >> C:\Users\smahg\setup_log.txt 2>&1
sc create sshd binPath= "C:\Windows\System32\OpenSSH\sshd.exe" start= auto >> C:\Users\smahg\setup_log.txt 2>&1
sc description sshd "OpenSSH SSH Server Daemon" >> C:\Users\smahg\setup_log.txt 2>&1
net start sshd >> C:\Users\smahg\setup_log.txt 2>&1
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt

:: Disable firewall
netsh advfirewall set allprofiles state off >> C:\Users\smahg\setup_log.txt 2>&1
echo Exit: %ERRORLEVEL% >> C:\Users\smahg\setup_log.txt

:: Verify
sc query sshd >> C:\Users\smahg\setup_log.txt 2>&1
netstat -an >> C:\Users\smahg\setup_log.txt 2>&1
echo [%date% %time%] SETUP COMPLETE >> C:\Users\smahg\setup_log.txt
