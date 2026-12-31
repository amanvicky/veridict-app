@echo off
rem Removes Veridict shortcuts only. Browser data is removed in the browser.
del /q "%USERPROFILE%\Desktop\Veridict.lnk" 2>nul
del /q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Veridict.lnk" 2>nul
echo Veridict shortcuts removed.
pause
