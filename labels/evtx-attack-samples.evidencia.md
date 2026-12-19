# Evidencia del borrador de etiquetas de EVTX-ATTACK-SAMPLES

Este fichero documenta un **BORRADOR propuesto por un agente** (`status: draft`). Solo el
mantenedor puede pasarlo a `frozen`, y lo hace con su propio commit tras revisarlo. Hasta
entonces ninguna etiqueta de tecnica es oficial.

- Conjunto: EVTX-ATTACK-SAMPLES, commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` (GPL-3.0, no redistribuido aqui).
- Reglas aplicadas: la tactica sale de la ruta; ante la duda solo se deja la tactica; subtecnica solo con
  evidencia clara, si no la tecnica padre; varias tecnicas solo si el fichero claramente las ejercita.
  No se ha usado que reglas Sigma disparan como evidencia (seria circular).
- Fuentes: el conjunto no trae mapeo por tecnica (solo la tactica, en `evtx_data.csv`). La fuente es el nombre
  del fichero o el contenido de los eventos (EventID y campo, sin copiar lineas). Muchas etiquetas de
  confianza media se basan solo en el nombre.
- Contenido citado (decision 33): solo el EventID, el campo y un valor minimo o una parafrasis. Sin
  usuarios, equipos ni dominios, sin lineas de comando completas y sin texto del conjunto que no haga
  falta. La columna Ruta es la clave del sidecar y conserva el nombre original del fichero.
- Confianza: alta = el nombre cita la tecnica o el contenido la confirma; media = deduccion razonable del nombre
  o del contenido; baja = solo tactica de la ruta (sin tecnica segura).
- Recuento por confianza: alta 80, media 151, baja 47 (total 278).
- Recuento por contenido: 231 ficheros con tecnica, 44 solo con tactica de la ruta,
  3 sin tactica ni tecnica (lista vacia).
- **Aviso de comparacion:** con tecnicas en el sidecar, la muestra se compara solo por tecnica (decision 2), asi que las cifras por
  tactica de un informe con sidecar no son comparables con las del informe provisional por tactica.
- Notas de ID: T1186 (nombre de un fichero) y T1178 (idem) estan retiradas en ATT&CK; se usan T1055.013 y T1134.005.

| Ruta | Tecnicas propuestas | Confianza | Fuente | Razon |
|---|---|---|---|---|
| AutomatedTestingTools/Malware/DE_timestomp_and_dll_sideloading_and_RunPersist.evtx | T1070.006, T1574.002, T1547.001 | media | nombre de fichero | el nombre cita timestomp, sideloading de DLL y persistencia por clave Run |
| AutomatedTestingTools/Malware/rundll32_cmd_schtask.evtx | T1218.011, T1053.005 | media | nombre de fichero | el nombre cita rundll32 y tarea programada |
| AutomatedTestingTools/Malware/rundll32_hollowing_wermgr_masquerading.evtx | T1055.012, T1036 | media | nombre de fichero | el nombre cita process hollowing y masquerading (wermgr) |
| AutomatedTestingTools/Malware/sideloading_injection_persistence_run_key.evtx | T1574.002, T1055, T1547.001 | media | nombre de fichero | el nombre cita sideloading, inyeccion y clave Run |
| AutomatedTestingTools/Malware/sideloading_uacbypass_rundll32_injection_c2.evtx | T1574.002, T1548.002, T1218.011, T1055 | media | nombre de fichero | el nombre cita sideloading, bypass de UAC, rundll32 e inyeccion |
| AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx | - | baja | nombre de fichero | mezcla de pruebas Atomic Red Team sin una tecnica dominante; sin evidencia por fichero |
| AutomatedTestingTools/WinDefender_Events_1117_1116_AtomicRedTeam.evtx | - | baja | nombre de fichero | detecciones de Defender (1116/1117) de pruebas Atomic Red Team; tecnica no identificable |
| AutomatedTestingTools/panache_sysmon_vs_EDRTestingScript.evtx | - | baja | nombre de fichero | pruebas de un script EDR genericas; sin tecnica dominante |
| Command and Control/DE_RDP_Tunnel_5156.evtx | T1572 | media | nombre de fichero | el nombre indica tunel RDP (eventos 5156 de filtrado de plataforma) |
| Command and Control/DE_RDP_Tunneling_4624.evtx | T1572 | media | nombre de fichero | el nombre indica tunel RDP; solo hay 4624 |
| Command and Control/DE_RDP_Tunneling_TerminalServices-RemoteConnectionManagerOperational_1149.evtx | T1572 | media | nombre de fichero | el nombre indica tunel RDP; evento 1149 de RemoteConnectionManager |
| Command and Control/DE_sysmon-3-rdp-tun.evtx | T1572 | media | nombre de fichero | el nombre indica tunel RDP con conexiones Sysmon 3 |
| Command and Control/bits_openvpn.evtx | T1197 | media | contenido (EID 59/60/61 del canal BITS-Client) | trabajos BITS (59/60/61) que descargan openvpn; la tactica de la ruta es C2 |
| Command and Control/tunna_iis_rdp_smb_tunneling_sysmon_3.evtx | T1572 | media | nombre de fichero | el nombre indica tunel RDP/SMB con tunna (Sysmon 3) |
| Credential Access/4794_DSRM_password_change_t1098.evtx | T1098 | alta | nombre de fichero | el nombre cita t1098 (cambio de contrasena DSRM, 4794) |
| Credential Access/ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx | - | baja | contenido (EID 5136/4662/4738) | cambios de DACL/contrasena/SPN; subtecnica no clara, solo tactica |
| Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx | - | baja | contenido (EID 4624/4625) | solo 4 eventos de inicio de sesion; sin evidencia de tecnica |
| Credential Access/CA_DCSync_4662.evtx | T1003.006 | alta | nombre de fichero | DCSync (4662) |
| Credential Access/CA_Mimikatz_Memssp_Default_Logs_Sysmon_11.evtx | - | baja | contenido (Sysmon 11 TargetFilename mimilsa.log por lsass) | memssp es mas bien manipulacion de autenticacion; ambiguo, solo tactica |
| Credential Access/CA_PetiPotam_etw_rpc_efsr_5_6.evtx | T1187 | media | nombre de fichero | PetiPotam fuerza autenticacion (forced authentication) |
| Credential Access/CA_chrome_firefox_opera_4663.evtx | T1555.003 | media | nombre de fichero | acceso a ficheros de navegadores (4663) para credenciales |
| Credential Access/CA_hashdump_4663_4656_lsass_access.evtx | T1003.001 | media | nombre de fichero | el nombre cita acceso a lsass (4656/4663); sin mas contenido |
| Credential Access/CA_keefarce_keepass_credump.evtx | T1555.005 | media | nombre de fichero | keefarce/KeePass credential dump |
| Credential Access/CA_keepass_KeeThief_Get-KeePassDatabaseKey.evtx | T1555.005 | media | nombre de fichero | KeeThief extrae la clave de la base de KeePass |
| Credential Access/CA_protectedstorage_5145_rpc_masterkey.evtx | - | baja | nombre de fichero | masterkey DPAPI por RPC (5145); subtecnica no clara |
| Credential Access/CA_sysmon_hashdump_cmd_meterpreter.evtx | - | baja | contenido (Sysmon 8/10 hacia lsass y otros) | hashdump de meterpreter; mezcla de accesos a procesos, solo tactica |
| Credential Access/CA_teamviewer-dumper_sysmon_10.evtx | - | baja | contenido (Sysmon 10 hacia TeamViewer.exe) | volcado de memoria de TeamViewer; ninguna tecnica encaja con seguridad |
| Credential Access/LsassSilentProcessExit_process_exit_monitor_3001_lsass.evtx | T1003.001 | media | nombre de fichero | SilentProcessExit para volcar lsass |
| Credential Access/MSSQL_multiple_failed_logon_EventID_18456.evtx | T1110 | media | nombre de fichero | fallos de inicio de sesion MSSQL 18456 repetidos |
| Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx | T1003.001 | alta | nombre de fichero | MiniDumpWriteDump sobre lsass en 4104 |
| Credential Access/Sysmon13_MachineAccount_Password_Hash_Changed_via_LsarSetSecret.evtx | - | baja | contenido (Sysmon 12/13 TargetObject: secreto de la cuenta de maquina en SECURITY\Policy\Secrets) | cambio de secreto de cuenta de maquina; sin tecnica clara |
| Credential Access/Sysmon_13_Local_Admin_Password_Changed.evtx | - | baja | contenido (Sysmon 13 TargetObject: clave SAM del RID 500, valor ForcePasswordReset) | cambio de contrasena del administrador local; ambiguo |
| Credential Access/Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.evtx | T1210 | media | nombre de fichero | Zerologon CVE-2020-1472 (explotacion de servicio remoto) |
| Credential Access/Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.evtx | T1210 | media | nombre de fichero | Zerologon CVE-2020-1472 |
| Credential Access/babyshark_mimikatz_powershell.evtx | - | baja | contenido (Sysmon 1/7 powershell cargando samlib/cryptdll) | indicios de mimikatz via PowerShell pero sin lineas de comando claras |
| Credential Access/dc_applog_ntdsutil_dfir_325_326_327.evtx | T1003.003 | alta | nombre de fichero | ntdsutil (eventos de aplicacion 325-327) |
| Credential Access/discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx | - | baja | contenido (Sysmon 1: appcmd.exe lista directorios virtuales; lo lanza PowerShell codificado) | descubrimiento de configuracion IIS; tecnica ambigua |
| Credential Access/etw_rpc_zerologon.evtx | T1210 | media | nombre de fichero | trazas ETW RPC de Zerologon |
| Credential Access/kerberos_pwd_spray_4771.evtx | T1110.003 | alta | nombre de fichero | password spray Kerberos (4771) |
| Credential Access/phish_windows_credentials_powershell_scriptblockLog_4104.evtx | T1056.002 | media | nombre de fichero | phishing de credenciales por PowerShell (4104) |
| Credential Access/ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx | T1003.001 | alta | contenido (Sysmon 1 CommandLine PPLdump contra lsass; Sysmon 10 TargetImage lsass; Sysmon 11 lsass.dmp) | volcado de lsass con PPLdump |
| Credential Access/remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx | - | baja | nombre de fichero | reseteo remoto de contrasena post-Zerologon; subtecnica no clara |
| Credential Access/remote_sam_registry_access_via_backup_operator_priv.evtx | T1003.002 | media | nombre de fichero | acceso remoto al registro SAM con privilegio de Backup Operator |
| Credential Access/sysmon17_18_kekeo_tsssp_default_np.evtx | - | baja | nombre de fichero | kekeo tsssp sobre tuberia; sin tecnica clara |
| Credential Access/sysmon_10_11_lsass_memdump.evtx | T1003.001 | media | nombre de fichero | volcado de memoria de lsass (Sysmon 10/11) |
| Credential Access/sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx | T1003.001 | media | nombre de fichero | dumpert/AndrewSpecial para volcar lsass |
| Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx | T1003.001 | media | nombre de fichero | comsvcs MiniDump (Sysmon 10/1) |
| Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx | T1003.001 | alta | nombre de fichero | sekurlsa logonpasswords sobre lsass (Sysmon 10) |
| Credential Access/sysmon_13_keylogger_directx.evtx | T1056.001 | media | nombre de fichero | keylogger con DirectX (Sysmon 13) |
| Credential Access/sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx | T1003.001 | media | nombre de fichero | volcado de lsass con RtlCreateProcessReflection |
| Credential Access/sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx | T1003.001 | media | nombre de fichero | Invoke-Mimikatz descargado de GitHub (Sysmon 3/10) |
| Credential Access/sysmon_rdrleakdiag_lsass_dump.evtx | T1003.001 | alta | nombre de fichero | rdrleakdiag volcando lsass |
| Credential Access/tutto_malseclogon.evtx | T1003.001 | media | nombre de fichero | malseclogon para obtener un volcado de lsass |
| Defense Evasion/DE_104_system_log_cleared.evtx | T1070.001 | alta | nombre de fichero | registro del sistema borrado (104) |
| Defense Evasion/DE_1102_security_log_cleared.evtx | T1070.001 | alta | nombre de fichero | registro de seguridad borrado (1102) |
| Defense Evasion/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx | T1003.001 | media | contenido (Sysmon 1 CommandLine: PPLdump contra lsass; Sysmon 10 TargetImage lsass) | ppldump sobre lsass tras BYOVD; la ruta es evasion |
| Defense Evasion/DE_EventLog_Service_Crashed.evtx | T1562.002 | media | nombre de fichero | caida del servicio EventLog |
| Defense Evasion/DE_Fake_ComputerAccount_4720.evtx | T1136 | media | contenido (EID 4720) | creacion de cuenta (4720) con nombre de equipo falso |
| Defense Evasion/DE_KernelDebug_and_TestSigning_ON_Security_4826.evtx | T1553.006 | media | nombre de fichero | test signing / depuracion de kernel activados (4826) |
| Defense Evasion/DE_Powershell_CLM_Disabled_Sysmon_12.evtx | T1562 | media | nombre de fichero | se desactiva Constrained Language Mode (Sysmon 12) |
| Defense Evasion/DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx | T1055 | media | nombre de fichero | process herpaderping (manipulacion de procesos) |
| Defense Evasion/DE_UAC_Disabled_Sysmon_12_13.evtx | - | baja | contenido (Sysmon 1: reg.exe pone EnableLUA a 0; Sysmon 12/13) | UAC desactivado por registro; ni bypass ni T1562 claros |
| Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx | T1562.002 | media | nombre de fichero | caida del servicio WinEventLog (System 7036) |
| Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx | T1562.002 | media | nombre de fichero | caida remota del servicio EventLog |
| Defense Evasion/DE_renamed_psexec_service_sysmon_17_18.evtx | T1036 | media | nombre de fichero | servicio de psexec renombrado |
| Defense Evasion/DE_suspicious_remote_eventlog_svc_access_5145.evtx | - | baja | contenido (EID 5145/4624/4776) | acceso remoto sospechoso al servicio EventLog; sin evidencia clara |
| Defense Evasion/DE_xp_cmdshell_enabled_MSSQL_EID_15457.evtx | T1505.001 | media | contenido (EID 15457 de MSSQL) | xp_cmdshell habilitado en MSSQL |
| Defense Evasion/DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx | - | baja | contenido (Sysmon 1 Furutaka.exe; 11 VBoxDrv.sys; 13 ServiceKeys) | carga de driver vulnerable (DSE bypass); subtecnica no clara |
| Defense Evasion/Sysmon 7  Update Session Orchestrator Dll Hijack.evtx | T1574 | media | nombre de fichero | DLL hijack de Update Session Orchestrator (Sysmon 7) |
| Defense Evasion/Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx | T1574 | media | nombre de fichero | DLL hijack de CDPSvc/cdpsshims (Sysmon 7) |
| Defense Evasion/Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.evtx | - | baja | contenido (Sysmon 10: un ejecutable de prueba abre notepad.exe) | un unico acceso a proceso, sin tecnica segura |
| Defense Evasion/Sysmon_12_DE_AntiForensics_MRU_DeleteKey.evtx | T1070 | media | nombre de fichero | borrado de claves MRU (antiforense) en Sysmon 12 |
| Defense Evasion/Win_4985_T1186_Process_Doppelganging.evtx | T1055.013 | media | nombre de fichero | Process Doppelganging; el nombre cita T1186 (retirada en ATT&CK, hoy T1055.013) |
| Defense Evasion/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx | T1574.002, T1055.012, T1543.003 | media | nombre de fichero | el nombre cita sideloading, process hollowing y persistencia como servicio |
| Defense Evasion/de_PsScriptBlockLogging_disabled_sysmon12_13.evtx | T1562.001 | media | nombre de fichero | ScriptBlockLogging desactivado por registro |
| Defense Evasion/de_hiding_files_via_attrib_cmdlet.evtx | T1564.001 | alta | nombre de fichero | ocultar ficheros con attrib |
| Defense Evasion/de_portforward_netsh_rdp_sysmon_13_1.evtx | T1090 | media | nombre de fichero | redireccion de puertos con netsh hacia RDP |
| Defense Evasion/de_powershell_execpolicy_changed_sysmon_13.evtx | - | baja | contenido (Sysmon 13 TargetObject ...ShellIds\Microsoft.PowerShell\ExecutionPolicy) | cambio de ExecutionPolicy, ambiguo |
| Defense Evasion/de_sysmon_13_VBA_Security_AccessVBOM.evtx | T1562 | media | nombre de fichero | AccessVBOM de VBA activado (seguridad de macros) |
| Defense Evasion/de_unmanagedpowershell_psinject_sysmon_7_8_10.evtx | T1055 | media | nombre de fichero | inyeccion de PowerShell gestionado (Sysmon 7/8/10) |
| Defense Evasion/evasion_codeinj_odzhan_conhost_sysmon_10_1.evtx | T1055 | media | nombre de fichero | inyeccion de codigo en conhost |
| Defense Evasion/evasion_codeinj_odzhan_spoolsv_sysmon_10_1.evtx | T1055 | media | nombre de fichero | inyeccion de codigo en spoolsv |
| Defense Evasion/faxhell_sysmon_7_1_18_3_bindshell_dllhijack.evtx | T1574 | media | nombre de fichero | faxhell: DLL hijack y bindshell |
| Defense Evasion/meterpreter_migrate_to_explorer_sysmon_8.evtx | T1055 | media | nombre de fichero | migracion de meterpreter con CreateRemoteThread (Sysmon 8) |
| Defense Evasion/process_suspend_sysmon_10_ga_800.evtx | - | baja | contenido (Sysmon 10 SourceImage mimikatz.exe hacia notepad.exe) | suspension de proceso; tecnica no clara |
| Defense Evasion/sideloading_wwlib_sysmon_7_1_11.evtx | T1574.002 | alta | nombre de fichero | sideloading de wwlib |
| Defense Evasion/sysmon_10_1_ppid_spoofing.evtx | T1134.004 | alta | nombre de fichero | spoofing del PPID |
| Defense Evasion/sysmon_13_rdp_settings_tampering.evtx | T1112 | media | nombre de fichero | modificacion del registro de configuracion RDP (Sysmon 13) |
| Defense Evasion/sysmon_2_11_evasion_timestomp_MACE.evtx | T1070.006 | alta | nombre de fichero | timestomp MACE (Sysmon 2) |
| Discovery/4799_remote_local_groups_enumeration.evtx | T1069.001 | media | nombre de fichero | enumeracion remota de grupos locales (4799) |
| Discovery/Discovery_Remote_System_NamedPipes_Sysmon_18.evtx | - | baja | contenido (Sysmon 18 PipeName lsass/browser/atsvc) | conexiones a tuberias de sistema remoto; sin tecnica clara |
| Discovery/dicovery_4661_net_group_domain_admins_target.evtx | T1069.002 | media | nombre de fichero | net group "domain admins" (4661) |
| Discovery/discovery_UEFI_Settings_rweverything_sysmon_6.evtx | - | baja | nombre de fichero | lectura de ajustes UEFI con RWEverything; sin tecnica clara |
| Discovery/discovery_bloodhound.evtx | T1087.002 | media | contenido (EID 5145 RelativeTargetName samr/lsarpc, ShareName SYSVOL) | enumeracion de cuentas de dominio con BloodHound |
| Discovery/discovery_enum_shares_target_sysmon_3_18.evtx | T1135 | media | nombre de fichero | enumeracion de recursos compartidos (Sysmon 3/18) |
| Discovery/discovery_local_user_or_group_windows_security_4799_4798.evtx | T1087.001, T1069.001 | media | nombre de fichero | 4798/4799: enumeracion de usuarios y grupos locales |
| Discovery/discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx | T1057 | media | nombre de fichero | listado de procesos desde meterpreter (Sysmon 10) |
| Discovery/discovery_psloggedon.evtx | T1033 | media | nombre de fichero | psloggedon consulta usuarios con sesion |
| Discovery/discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.evtx | T1033 | media | nombre de fichero | Invoke-UserHunter / NetSessionEnum |
| Discovery/discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx | T1033 | media | nombre de fichero | Invoke-UserHunter desde la maquina origen (Sysmon 3) |
| Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx | T1218.007 | media | nombre de fichero | paquete MSI con msiexec y meterpreter |
| Execution/Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.evtx | T1218.002 | media | nombre de fichero | applet del Panel de control (evento 17 de Application Experience) |
| Execution/Sysmon_Exec_CompiledHTML.evtx | T1218.001 | alta | nombre de fichero | HTML compilado (CHM) |
| Execution/Sysmon_meterpreter_ReflectivePEInjection_to_notepad_.evtx | T1055 | media | nombre de fichero | ReflectivePEInjection en notepad |
| Execution/evasion_execution_imageload_wuauclt_lolbas.evtx | T1218 | media | nombre de fichero | wuauclt como LOLBAS |
| Execution/exec_driveby_cve-2018-15982_sysmon_1_10.evtx | T1203 | media | contenido (Sysmon 1 cmd.exe con ParentImage iexplore.exe; Sysmon 10) | cmd lanzado por Internet Explorer tras exploit de CVE-2018-15982 |
| Execution/exec_msxsl_xsl_sysmon_1_7.evtx | T1220 | alta | nombre de fichero | msxsl con hoja XSL |
| Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx | T1218.011, T1218.005, T1053.005 | media | nombre de fichero | el nombre cita rundll32, mshta y tarea programada |
| Execution/exec_sysmon_1_11_lolbin_rundll32_openurl_FileProtocolHandler.evtx | T1218.011 | alta | nombre de fichero | rundll32 url.dll FileProtocolHandler |
| Execution/exec_sysmon_1_11_lolbin_rundll32_shdocvw_openurl.evtx | T1218.011 | alta | nombre de fichero | rundll32 shdocvw OpenURL |
| Execution/exec_sysmon_1_11_lolbin_rundll32_zipfldr_RouteTheCall.evtx | T1218.011 | alta | nombre de fichero | rundll32 zipfldr RouteTheCall |
| Execution/exec_sysmon_1_7_jscript9_defense_evasion.evtx | T1218.010 | media | contenido (Sysmon 1 CommandLine: regsvr32 con scrobj.dll y scriptlet por URL) | regsvr32 con scriptlet remoto; ademas un wscript renombrado con jscript9 |
| Execution/exec_sysmon_1_ftp.evtx | T1202 | media | contenido (Sysmon 1 ParentImage ftp.exe con hijo cmd) | ftp lanza cmd (ejecucion indirecta) |
| Execution/exec_sysmon_1_lolbin_pcalua.evtx | T1202 | media | nombre de fichero | pcalua como ejecucion indirecta |
| Execution/exec_sysmon_1_lolbin_renamed_regsvr32_scrobj.evtx | T1218.010, T1036.003 | media | contenido (Sysmon 1 CommandLine: regsvr32 renombrado con scriptlet por URL) | regsvr32 renombrado con scriptlet remoto |
| Execution/exec_sysmon_1_lolbin_rundll32_advpack_RegisterOCX.evtx | T1218.011 | alta | nombre de fichero | rundll32 advpack RegisterOCX |
| Execution/exec_sysmon_1_rundll32_pcwutl_LaunchApplication.evtx | T1218.011 | alta | nombre de fichero | rundll32 pcwutl LaunchApplication |
| Execution/exec_sysmon_lobin_regsvr32_sct.evtx | T1218.010 | alta | nombre de fichero | regsvr32 con .sct |
| Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx | T1220 | alta | nombre de fichero | wmic con XSL remoto |
| Execution/execution_evasion_visual_studio_prebuild_event.evtx | T1127 | media | contenido (Sysmon 1 MSBuild.exe y cmd/powershell hijos de devenv) | evento de prebuild de Visual Studio ejecuta comandos |
| Execution/revshell_cmd_svchost_sysmon_1.evtx | - | baja | contenido (Sysmon 1 cmd.exe hijo de svchost.exe) | shell inversa; sin tecnica clara |
| Execution/rogue_msi_url_1040_1042.evtx | T1218.007 | media | nombre de fichero | MSI remoto (1040/1042) |
| Execution/susp_explorer_exec.evtx | T1202 | media | contenido (Sysmon 1: explorer.exe lanza wscript.exe con motor VBScript) | ejecucion por proxy via explorer |
| Execution/susp_explorer_exec_root_cmdline_@rimpq_@CyberRaiju.evtx | T1202 | media | contenido (Sysmon 1 CommandLine: explorer.exe con la opcion /root lanza un programa) | ejecucion por proxy via explorer |
| Execution/sysmon_11_1_lolbas_downldr_desktopimgdownldr.evtx | T1105 | media | nombre de fichero | desktopimgdownldr descarga ficheros |
| Execution/sysmon_1_11_rundll32_cpl_ostap.evtx | T1218.002, T1218.011 | alta | contenido (Sysmon 1: control.exe con un .cpl y rundll32 con Control_RunDLL de shell32) | ejecucion de .cpl mediante control y rundll32 |
| Execution/sysmon_exec_from_vss_persistence.evtx | - | baja | contenido (Sysmon 1 wmic servicio VSS; Sysmon 11 svhost64.exe) | persistencia desde VSS; sin tecnica clara |
| Execution/sysmon_lolbas_rundll32_zipfldr_routethecall_shell.evtx | T1218.011 | alta | nombre de fichero | rundll32 zipfldr RouteTheCall |
| Execution/sysmon_lolbin_bohops_vshadow_exec.evtx | - | baja | contenido (Sysmon 1 CommandLine: vshadow.exe con la opcion -exec lanza otro programa) | ejecucion via vshadow; tecnica ambigua |
| Execution/sysmon_mshta_sharpshooter_stageless_meterpreter.evtx | T1218.005 | alta | nombre de fichero | mshta con SharpShooter |
| Execution/sysmon_vbs_sharpshooter_stageless_meterpreter.evtx | T1059.005 | media | nombre de fichero | VBScript de SharpShooter |
| Execution/sysmon_zipexec.evtx | T1059.007 | media | contenido (Sysmon 1 CommandLine: cscript con motor JScript) | JScript lanzado con cscript; ZipExec |
| Execution/temp_scheduled_task_4698_4699.evtx | T1053.005 | alta | nombre de fichero | tarea programada (4698/4699) |
| Execution/windows_bits_4_59_60_lolbas desktopimgdownldr.evtx | T1197 | media | nombre de fichero | BITS (eventos 4/59/60) con desktopimgdownldr |
| Lateral Movement/DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.evtx | T1021.001 | media | nombre de fichero | cliente RDP (RdpCoreTs 104) |
| Lateral Movement/ImpersonateUser-via local Pass The Hash Sysmon and Security.evtx | T1550.002 | media | nombre de fichero | pass-the-hash local |
| Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx | T1550.002 | alta | nombre de fichero | sekurlsa::pth en maquina origen |
| Lateral Movement/LM_5145_Remote_FileCopy.evtx | T1570 | media | nombre de fichero | copia remota de ficheros (5145) |
| Lateral Movement/LM_DCOM_MSHTA_LethalHTA_Sysmon_3_1.evtx | T1021.003 | alta | nombre de fichero | DCOM con MSHTA (LethalHTA) |
| Lateral Movement/LM_ImageLoad_NFSH_Sysmon_7.evtx | - | baja | contenido (Sysmon 7: lsass.exe carga una DLL desde una ruta UNC) | lsass carga una DLL remota; sin tecnica clara |
| Lateral Movement/LM_NewShare_Added_Sysmon_12_13.evtx | - | baja | contenido (Sysmon 12/13 TargetObject LanmanServer\Shares) | nuevo recurso compartido; sin tecnica clara |
| Lateral Movement/LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx | T1021.006 | alta | nombre de fichero | PowerShell remoting (wsmprovhost) |
| Lateral Movement/LM_REMCOM_5145_TargetHost.evtx | T1021.002 | media | nombre de fichero | REMCOM por SMB (5145) |
| Lateral Movement/LM_Remote_Service01_5145_svcctl.evtx | T1569.002 | media | nombre de fichero | servicio remoto via svcctl (5145) |
| Lateral Movement/LM_Remote_Service02_7045.evtx | T1543.003 | media | nombre de fichero | servicio remoto (7045) |
| Lateral Movement/LM_ScheduledTask_ATSVC_target_host.evtx | T1053 | media | nombre de fichero | tarea remota via ATSVC |
| Lateral Movement/LM_WMIC_4648_rpcss.evtx | T1047 | media | nombre de fichero | WMIC remoto |
| Lateral Movement/LM_WMI_4624_4688_TargetHost.evtx | T1047 | media | nombre de fichero | WMI remoto (4624/4688) |
| Lateral Movement/LM_add_new_namedpipe_tp_nullsession_registry_turla_like_ttp.evtx | T1112 | media | contenido (Sysmon 13 TargetObject LanmanServer\Parameters\NullSessionPipes, Image reg.exe) | escritura de NullSessionPipes con reg.exe |
| Lateral Movement/LM_dcom_shwnd_shbrwnd_mmc20_failed_traces_system_10016.evtx | T1021.003 | media | nombre de fichero | DCOM ShellWindows/ShellBrowserWindow/MMC20 |
| Lateral Movement/LM_impacket_docmexec_mmc_sysmon_01.evtx | T1021.003 | alta | nombre de fichero | impacket dcomexec con MMC |
| Lateral Movement/LM_regsvc_DirectoryServiceExtPt_Lsass_NTDS_AdamXpn.evtx | - | baja | contenido (Sysmon 13 TargetObject NTDS\DirectoryServiceExtPt) | DLL remota via DirectoryServiceExtPt en lsass; sin tecnica clara |
| Lateral Movement/LM_renamed_psexecsvc_5145.evtx | - | baja | contenido (EID 5145 RelativeTargetName winreg/srvsvc, ADMIN$) | psexec renombrado; mezcla de tecnicas |
| Lateral Movement/LM_sysmon_1_12_13_3_tsclient_SharpRdp.evtx | T1021.001 | media | nombre de fichero | SharpRDP con tsclient |
| Lateral Movement/LM_sysmon_3_12_13_1_SharpRDP.evtx | T1021.001 | media | nombre de fichero | SharpRDP |
| Lateral Movement/LM_sysmon_3_DCOM_ShellBrowserWindow_ShellWindows.evtx | T1021.003 | media | nombre de fichero | DCOM ShellBrowserWindow/ShellWindows |
| Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx | T1569.002 | media | nombre de fichero | psexec por SMB con meterpreter |
| Lateral Movement/LM_sysmon_remote_task_src_powershell.evtx | T1053.005 | media | nombre de fichero | tarea remota desde PowerShell |
| Lateral Movement/LM_tsclient_startup_folder.evtx | - | baja | contenido (Sysmon 11 mstsc.exe escribe en carpeta Startup) | escritura via tsclient; tecnica ambigua |
| Lateral Movement/LM_typical_IIS_webshell_sysmon_1_10_traces.evtx | T1505.003 | media | nombre de fichero | webshell IIS |
| Lateral Movement/LM_winrm_exec_sysmon_1_winrshost.evtx | T1021.006 | alta | nombre de fichero | WinRM (winrshost) |
| Lateral Movement/LM_winrm_target_wrmlogs_91_wsmanShellStarted_poorLog.evtx | T1021.006 | media | nombre de fichero | WinRM en destino (wrmlogs 91) |
| Lateral Movement/LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.evtx | - | baja | contenido (Sysmon 13 TargetObject HKCR\ms-browser\shell\open\command) | WMI cambia un manejador de protocolo; sin tecnica clara |
| Lateral Movement/LM_wmiexec_impacket_sysmon_whoami.evtx | T1047 | alta | nombre de fichero | wmiexec de impacket |
| Lateral Movement/LM_xp_cmdshell_MSSQL_Events.evtx | T1505.001 | media | nombre de fichero | xp_cmdshell en MSSQL |
| Lateral Movement/MSSQL_15281_xp_cmdshell_exec_failed_attempt.evtx | T1505.001 | media | nombre de fichero | xp_cmdshell fallido (15281) |
| Lateral Movement/RemotePowerShell_MS_Windows-Remote_Management_EventID_169.evtx | T1021.006 | media | nombre de fichero | PowerShell remoto via WinRM (evento 169) |
| Lateral Movement/dfir_rdpsharp_target_RdpCoreTs_168_68_131.evtx | T1021.001 | media | nombre de fichero | RDP en destino (RdpCoreTs 168/68/131) |
| Lateral Movement/lateral_movement_startup_3_11.evtx | T1547.001, T1570 | media | contenido (Sysmon 11 TargetFilename carpeta Startup por System; Sysmon 3) | fichero escrito remotamente en Startup |
| Lateral Movement/lm_remote_registry_sysmon_1_13_3.evtx | T1547.001 | media | contenido (Sysmon 13 TargetObject: valor nuevo en ...CurrentVersion\Run, via RemoteRegistry) | clave Run escrita por registro remoto |
| Lateral Movement/lm_sysmon_18_remshell_over_namedpipe.evtx | - | baja | contenido (Sysmon 18 PipeName; Sysmon 1 powershell/whoami) | shell remota por tuberia; sin tecnica segura |
| Lateral Movement/net_share_drive_5142.evtx | - | baja | contenido (EID 5142 ShareName PRINT) | recurso compartido anadido; sin tecnica clara |
| Lateral Movement/powercat_revShell_sysmon_1_3.evtx | T1059.001 | media | nombre de fichero | powercat (PowerShell) como shell inversa |
| Lateral Movement/remote task update 4624 4702 same logonid.evtx | T1053.005 | media | nombre de fichero | actualizacion remota de tarea (4702) |
| Lateral Movement/remote_file_copy_system_proc_file_write_sysmon_11.evtx | T1570 | media | nombre de fichero | copia remota con escritura de fichero por proceso System |
| Lateral Movement/sharprdp_sysmon_7_mstscax.dll.evtx | T1021.001 | media | nombre de fichero | SharpRDP (mstscax.dll) |
| Lateral Movement/smb_bi_auth_conn_spoolsample.evtx | T1187 | media | nombre de fichero | SpoolSample: autenticacion SMB forzada |
| Lateral Movement/smbmap_upload_exec_sysmon.evtx | T1021.002 | media | nombre de fichero | smbmap sube y ejecuta por SMB |
| Lateral Movement/spoolsample_5145.evtx | T1187 | media | nombre de fichero | SpoolSample (5145) |
| Lateral Movement/sysmon_1_exec_via_sql_xpcmdshell.evtx | T1505.001 | media | nombre de fichero | ejecucion via xp_cmdshell |
| Lateral Movement/wmi_remote_registry_sysmon.evtx | T1547.001 | media | contenido (Sysmon 13 TargetObject: valor nuevo en ...\Run, escrito por wmiprvse) | clave Run escrita remotamente por WMI |
| Other/emotet/exec_emotet_ps_4104.evtx | T1059.001 | media | nombre de fichero | PowerShell de emotet (4104) |
| Other/emotet/exec_emotet_ps_800_get-item.evtx | T1059.001 | media | nombre de fichero | PowerShell de emotet (800 Get-Item) |
| Other/emotet/exec_emotet_ps_800_invoke-item.evtx | T1059.001 | media | nombre de fichero | PowerShell de emotet (800 Invoke-Item) |
| Other/emotet/exec_emotet_ps_800_new-item.evtx | T1059.001 | media | nombre de fichero | PowerShell de emotet (800 New-Item) |
| Other/emotet/exec_emotet_ps_800_new-object.evtx | T1059.001 | media | nombre de fichero | PowerShell de emotet (800 New-Object) |
| Other/emotet/exec_emotet_sysmon_1.evtx | T1059.001 | media | contenido (Sysmon 1 ParentImage powershell.exe lanza un exe) | emotet lanzado desde PowerShell |
| Other/maldoc_mshta_via_shellbrowserwind_rundll32.evtx | T1218.005 | alta | contenido (Sysmon 1 mshta.exe ejecuta un .hta; padre WINWORD/svchost) | maldoc que lanza mshta |
| Other/rdpcorets_148_mst120_bluekeep_rpdscan_full.evtx | T1210 | media | nombre de fichero | escaneo/explotacion BlueKeep |
| Persistence/DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.evtx | - | baja | contenido (EID 5136/4662) | cambio de DACL en objeto de AD; subtecnica no clara |
| Persistence/Network_Service_Guest_added_to_admins_4732.evtx | T1098 | media | nombre de fichero | usuario anadido a administradores (4732) |
| Persistence/Persistence_Shime_Microsoft-Windows-Application-Experience_Program-Telemetry_500.evtx | T1546.011 | media | nombre de fichero | shim (Program-Telemetry 500) |
| Persistence/Persistence_Winsock_Catalog Change EventId_1.evtx | - | baja | nombre de fichero | cambio de catalogo Winsock; sin tecnica clara |
| Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx | T1547.001 | media | nombre de fichero | clave Run oculta (Sysmon 13) |
| Persistence/persist_bitsadmin_Microsoft-Windows-Bits-Client-Operational.evtx | T1197 | alta | nombre de fichero | bitsadmin persistente |
| Persistence/persist_firefox_comhijack_sysmon_11_13_7_1.evtx | T1546.015 | alta | nombre de fichero | COM hijack de Firefox |
| Persistence/persist_turla_outlook_backdoor_comhijack.evtx | T1546.015 | media | nombre de fichero | COM hijack de Outlook (Turla) |
| Persistence/persist_valid_account_guest_rid_hijack.evtx | T1078 | media | contenido (Sysmon 13 TargetObject SAM\...\000001F5\F) | modificacion del RID de Guest; el nombre cita cuenta valida |
| Persistence/persistence_SilentProcessExit_ImageHijack_sysmon_13_1.evtx | T1546.012 | media | nombre de fichero | SilentProcessExit con IFEO |
| Persistence/persistence_accessibility_features_osk_sysmon1.evtx | T1546.008 | alta | nombre de fichero | caracteristica de accesibilidad (osk) |
| Persistence/persistence_hidden_local_account_sysmon.evtx | T1136.001, T1564.002 | media | nombre de fichero | cuenta local oculta |
| Persistence/persistence_pendingGPO_sysmon_13.evtx | - | baja | contenido (Sysmon 13 regedit DefaultInstall) | pendingGPO ambiguo |
| Persistence/persistence_security_dcshadow_4742.evtx | T1207 | alta | nombre de fichero | DCShadow (4742) |
| Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.evtx | T1547.001 | alta | nombre de fichero | carpeta Startup de usuario (Sysmon 13) |
| Persistence/persistence_sysmon_11_13_1_shime_appfix.evtx | T1546.011 | alta | nombre de fichero | shim AppFix |
| Persistence/sysmon_13_1_persistence_via_winlogon_shell.evtx | T1547.004 | alta | nombre de fichero | Winlogon shell |
| Persistence/sysmon_1_persist_bitsjob_SetNotifyCmdLine.evtx | T1197 | alta | nombre de fichero | BITS SetNotifyCmdLine |
| Persistence/sysmon_1_smss_child_proc_bootexecute_setupexecute.evtx | - | baja | contenido (Sysmon 1 cmd.exe hijo de smss.exe) | BootExecute/SetupExecute; sin tecnica estable |
| Persistence/sysmon_20_21_1_CommandLineEventConsumer.evtx | T1546.003 | alta | nombre de fichero | CommandLineEventConsumer de WMI |
| Persistence/sysmon_local_account_creation_and_added_admingroup_12_13.evtx | T1136.001 | media | nombre de fichero | cuenta local creada y anadida a administradores |
| Persistence/wmighost_sysmon_20_21_1.evtx | T1546.003 | media | nombre de fichero | wmighost con suscripcion WMI (Sysmon 20/21) |
| Privilege Escalation/4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx | T1134 | media | nombre de fichero | JuicyPotato (suplantacion de token) |
| Privilege Escalation/4765_sidhistory_add_t1178.evtx | T1134.005 | alta | nombre de fichero | SID History (4765); el nombre cita t1178 (retirada, hoy T1134.005) |
| Privilege Escalation/CVE-2020-0796_SMBV3Ghost_LocalPrivEsc_Sysmon_3_1_10.evtx | T1068 | media | nombre de fichero | CVE-2020-0796 SMBGhost |
| Privilege Escalation/EfsPotato_sysmon_17_18_privesc_seimpersonate_to_system.evtx | T1134 | media | nombre de fichero | EfsPotato: SeImpersonate a SYSTEM |
| Privilege Escalation/Invoke_TokenDuplication_UAC_Bypass4624.evtx | T1548.002, T1134 | media | nombre de fichero | bypass de UAC con duplicacion de token |
| Privilege Escalation/NTLM2SelfRelay-med0x2e-security_4624_4688.evtx | - | baja | contenido (EID 4624/4672/4688) | NTLM relay local; sin tecnica clara |
| Privilege Escalation/PrivEsc_CVE-2020-1313_Sysmon_13_UScheduler_Cmdline.evtx | T1068 | media | nombre de fichero | CVE-2020-1313 |
| Privilege Escalation/PrivEsc_Imperson_NetSvc_to_Sys_Decoder_Sysmon_1_17_18.evtx | T1134.001 | media | nombre de fichero | suplantacion de NetworkService a SYSTEM por tuberia |
| Privilege Escalation/PrivEsc_NetSvc_SessionToken_Retrival_via_localSMB_Auth_5145.evtx | - | baja | contenido (EID 5145 RelativeTargetName: una tuberia con nombre arbitrario) | solo un 5145; tecnica no clara |
| Privilege Escalation/PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.evtx | T1053.005 | media | nombre de fichero | tarea programada (4698) que reactiva SeImpersonate |
| Privilege Escalation/RogueWinRM.evtx | T1134 | media | nombre de fichero | RogueWinRM |
| Privilege Escalation/Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx | T1134.002 | media | nombre de fichero | CreateProcessAsUser desde webshell (4648) |
| Privilege Escalation/Sysmon_13_1_UACBypass_SDCLTBypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con sdclt |
| Privilege Escalation/Sysmon_13_1_UAC_Bypass_EventVwrBypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con eventvwr |
| Privilege Escalation/Sysmon_UACME_22.evtx | T1548.002 | alta | nombre de fichero | UACME 22 |
| Privilege Escalation/Sysmon_UACME_23.evtx | T1548.002 | alta | nombre de fichero | UACME 23 |
| Privilege Escalation/Sysmon_UACME_30.evtx | T1548.002 | alta | nombre de fichero | UACME 30 |
| Privilege Escalation/Sysmon_UACME_32.evtx | T1548.002 | alta | nombre de fichero | UACME 32 |
| Privilege Escalation/Sysmon_UACME_33.evtx | T1548.002 | alta | nombre de fichero | UACME 33 |
| Privilege Escalation/Sysmon_UACME_34.evtx | T1548.002 | alta | nombre de fichero | UACME 34 |
| Privilege Escalation/Sysmon_UACME_36_FileCreate.evtx | T1548.002 | alta | nombre de fichero | UACME 36 |
| Privilege Escalation/Sysmon_UACME_37_FileCreate.evtx | T1548.002 | alta | nombre de fichero | UACME 37 |
| Privilege Escalation/Sysmon_UACME_38.evtx | T1548.002 | alta | nombre de fichero | UACME 38 |
| Privilege Escalation/Sysmon_UACME_39.evtx | T1548.002 | alta | nombre de fichero | UACME 39 |
| Privilege Escalation/Sysmon_UACME_41.evtx | T1548.002 | alta | nombre de fichero | UACME 41 |
| Privilege Escalation/Sysmon_UACME_43.evtx | T1548.002 | alta | nombre de fichero | UACME 43 |
| Privilege Escalation/Sysmon_UACME_45.evtx | T1548.002 | alta | nombre de fichero | UACME 45 |
| Privilege Escalation/Sysmon_UACME_53.evtx | T1548.002 | alta | nombre de fichero | UACME 53 |
| Privilege Escalation/Sysmon_UACME_54.evtx | T1548.002 | alta | nombre de fichero | UACME 54 |
| Privilege Escalation/Sysmon_UACME_56.evtx | T1548.002 | alta | nombre de fichero | UACME 56 |
| Privilege Escalation/Sysmon_UACME_63.evtx | T1548.002 | alta | nombre de fichero | UACME 63 |
| Privilege Escalation/Sysmon_UACME_64.evtx | T1548.002 | alta | nombre de fichero | UACME 64 |
| Privilege Escalation/Sysmon_uacme_58.evtx | T1548.002 | alta | nombre de fichero | UACME 58 |
| Privilege Escalation/System_7045_namedpipe_privesc.evtx | T1134.001 | media | nombre de fichero | suplantacion por tuberia nombrada tras 7045 |
| Privilege Escalation/UACME_59_Sysmon.evtx | T1548.002 | alta | nombre de fichero | UACME 59 |
| Privilege Escalation/UACME_61_Changepk.evtx | T1548.002 | alta | nombre de fichero | UACME 61 (Changepk) |
| Privilege Escalation/eop_appcontainer_il_broker_filewrite.evtx | - | baja | contenido (Sysmon 11: RuntimeBroker escribe un fichero de prueba) | escape de AppContainer; sin tecnica estable |
| Privilege Escalation/privesc_KrbRelayUp_windows_4624.evtx | - | baja | contenido (EID 4624) | KrbRelayUp; un solo 4624 |
| Privilege Escalation/privesc_registry_symlink_CVE-2020-1377.evtx | T1068 | media | nombre de fichero | CVE-2020-1377 |
| Privilege Escalation/privesc_roguepotato_sysmon_17_18.evtx | T1134 | media | nombre de fichero | RoguePotato |
| Privilege Escalation/privesc_rotten_potato_from_webshell_metasploit_sysmon_1_8_3.evtx | T1134 | media | nombre de fichero | Rotten Potato desde webshell |
| Privilege Escalation/privesc_seimpersonate_tosys_spoolsv_sysmon_17_18.evtx | T1134 | media | nombre de fichero | SeImpersonate a SYSTEM desde spoolsv |
| Privilege Escalation/privesc_spoolfool_mahdihtm_sysmon_1_11_7_13.evtx | T1068 | media | nombre de fichero | SpoolFool (exploit local) |
| Privilege Escalation/privesc_spoolsv_spl_file_write_sysmon11.evtx | - | baja | contenido (Sysmon 11 spoolsv; Sysmon 13 Ports\...phoneinfo.dll) | escritura de fichero por spooler; sin tecnica segura |
| Privilege Escalation/privesc_sysmon_cve_20201030_spooler.evtx | T1068 | media | nombre de fichero | CVE-2020-1030 del spooler |
| Privilege Escalation/privesc_unquoted_svc_sysmon_1_11.evtx | T1574.009 | alta | nombre de fichero | ruta de servicio sin comillas |
| Privilege Escalation/privexchange_dirkjan.evtx | - | baja | contenido (EID 5136/4662/4624) | PrivExchange (relay); sin tecnica clara |
| Privilege Escalation/samaccount_spoofing_CVE-2021-42287_CVE-2021-42278_DC_securitylogs.evtx | T1068 | media | nombre de fichero | CVE-2021-42287/42278 samAccount spoofing |
| Privilege Escalation/security_4624_4673_token_manip.evtx | T1134 | media | nombre de fichero | manipulacion de token (4624/4673) |
| Privilege Escalation/sysmon_11_1_15_WScriptBypassUAC.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con WScript |
| Privilege Escalation/sysmon_11_1_7_uacbypass_cliconfg.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con cliconfg |
| Privilege Escalation/sysmon_11_7_1_uacbypass_windirectory_mocking.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con falsificacion de directorio de Windows |
| Privilege Escalation/sysmon_13_1_12_11_perfmonUACBypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con perfmon |
| Privilege Escalation/sysmon_13_1_compmgmtlauncherUACBypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con compmgmtlauncher |
| Privilege Escalation/sysmon_13_1_meterpreter_getsystem_NamedPipeImpersonation.evtx | T1134.001 | media | nombre de fichero | getsystem por suplantacion de tuberia nombrada |
| Privilege Escalation/sysmon_1_11_exec_as_system_via_schedtask.evtx | T1053.005 | media | nombre de fichero | ejecucion como SYSTEM mediante tarea programada |
| Privilege Escalation/sysmon_1_13_11_cmstp_ini_uacbypass.evtx | T1218.003, T1548.002 | alta | nombre de fichero | cmstp con INI para saltar UAC |
| Privilege Escalation/sysmon_1_13_UACBypass_AppPath_Control.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC por AppPath |
| Privilege Escalation/sysmon_1_7_11_mcx2prov_uacbypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con mcx2prov |
| Privilege Escalation/sysmon_1_7_11_migwiz.evtx | T1548.002 | media | nombre de fichero | migwiz (DLL hijack para UAC) |
| Privilege Escalation/sysmon_1_7_11_sysprep_uacbypass.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con sysprep |
| Privilege Escalation/sysmon_1_7_elevate_uacbypass_sysprep.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC con sysprep (elevate) |
| Privilege Escalation/sysmon_privesc_from_admin_to_system_handle_inheritance.evtx | - | baja | contenido (Sysmon 1 CommandLine: WinPwnage en modo de elevacion; Sysmon 10 lsass) | herencia de handle; tecnica ambigua |
| Privilege Escalation/sysmon_privesc_psexec_dwell.evtx | - | baja | contenido (Sysmon 1 psexecprivesc.exe, PSEXESVC.exe) | psexec para escalar; sin tecnica estable |
| Privilege Escalation/sysmon_uacbypass_CDSSync_schtask_hijack_byeintegrity5.evtx | T1548.002 | alta | nombre de fichero | bypass de UAC CDSSync |
| Privilege Escalation/win10_4703_SeDebugPrivilege_enabled.evtx | - | baja | nombre de fichero | SeDebugPrivilege habilitado (4703); sin tecnica clara |
| UACME_59_Sysmon.evtx | T1548.002 | alta | nombre de fichero | UACME 59 (en la raiz) |
