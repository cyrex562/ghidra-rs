
int __cdecl WinMainCRTStartup(void)

{
  int iVar1;
  
  __mingw_app_type = 1;
  iVar1 = __tmainCRTStartup();
  return iVar1;
}

