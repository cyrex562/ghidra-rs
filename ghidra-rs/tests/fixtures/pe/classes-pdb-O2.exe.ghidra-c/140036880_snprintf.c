
int __cdecl snprintf(char *param_1,ulong64 param_2,char *param_3)

{
  int iVar1;
  ulong64 *puVar2;
  undefined1 local_res20 [8];
  
  puVar2 = __local_stdio_printf_options();
  iVar1 = __stdio_common_vsprintf(*puVar2 | 2,param_1,param_2,param_3,0,local_res20);
  return iVar1;
}

