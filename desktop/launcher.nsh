!include "WordFunc.nsh"
!macro customInit
  ${IfNot} ${Silent}
    ReadRegStr $R7 HKCU "${INSTALL_REGISTRY_KEY}" "InstallLocation"
    ReadRegStr $R8 HKCU "${UNINSTALL_REGISTRY_KEY}" "DisplayVersion"
    ${If} $R7 != ""
    ${AndIf} $R8 != ""
    ${AndIf} ${FileExists} "$R7\${APP_EXECUTABLE_FILENAME}"
      ${VersionCompare} "$R8" "${VERSION}" $R9
      ${If} $R9 != 2
        Exec '"$R7\${APP_EXECUTABLE_FILENAME}"'
        Quit
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend
