
int __cdecl swprintf(wchar_t *param_1,ulong64 param_2,wchar_t *param_3)

{
  int iVar1;
  int iVar2;
  ulong64 *puVar3;
  undefined1 local_res20 [8];
  
  iVar2 = -1;
  if (param_1 != (wchar_t *)0x0 || param_2 != 0) {
    puVar3 = __local_stdio_printf_options();
    iVar1 = __stdio_common_vswprintf(*puVar3,param_1,param_2,param_3,0,local_res20);
    iVar2 = -1;
    if (-1 < iVar1) {
      iVar2 = iVar1;
    }
  }
  return iVar2;
}

