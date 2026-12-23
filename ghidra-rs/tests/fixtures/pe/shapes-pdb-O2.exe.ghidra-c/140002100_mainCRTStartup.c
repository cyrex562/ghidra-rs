
int __cdecl mainCRTStartup(void)

{
  int iVar1;
  
  __mingw_app_type = 0;
  iVar1 = __tmainCRTStartup();
  return iVar1;
}

