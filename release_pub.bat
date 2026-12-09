@echo on
chcp 65001
set currentpath=%cd%
set currentversion=v1.3.24
set currentdescription=请在闲时升级,升级前先查看详情，https://doc.samwaf.com/quickstart/Update.html
set descfile=%currentpath%\release\release_notes_%currentversion%.md
if not exist "%currentpath%\release" mkdir "%currentpath%\release"
if not exist "%descfile%" (
    where node >nul 2>nul
    if not errorlevel 1 (
        node "%currentpath%\.github\scripts\release_notes.cjs" render --tag %currentversion% --out "%descfile%"
    )
)
set descargs=-desc "%currentdescription%"
if exist "%descfile%" (
    set descargs=-desc-file "%descfile%"
)
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\samwaf_update -platform windows-amd64 %currentpath%\release\githubci\%currentversion%\SamWaf64.exe %currentversion%
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\samwaf_update -platform linux-amd64 %currentpath%\release\githubci\%currentversion%\SamWafLinux64 %currentversion%
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\win7\samwaf_update -platform windows-amd64 %currentpath%\release\githubci\%currentversion%\SamWaf64ForWin7Win8Win2008.exe %currentversion%
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\samwaf_update -platform linux-arm64 %currentpath%\release\githubci\%currentversion%\SamWafLinuxArm64 %currentversion%
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\samwaf_update -platform darwin-arm64 %currentpath%\release\githubci\%currentversion%\SamWafDarwinArm64 %currentversion%
%currentpath%\setup\go_gen_updatefile\go_gen_updatefile.exe %descargs% -o %currentpath%\release\web\samwaf_update -platform darwin-amd64 %currentpath%\release\githubci\%currentversion%\SamWafDarwinAmd64 %currentversion%