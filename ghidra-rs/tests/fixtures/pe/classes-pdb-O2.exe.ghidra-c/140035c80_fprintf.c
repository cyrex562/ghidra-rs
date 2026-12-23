
int __cdecl fprintf(_iobuf *param_1,char *param_2)

{
  int iVar1;
  ulong64 *puVar2;
  undefined1 local_res18 [16];
  
  puVar2 = __local_stdio_printf_options();
  iVar1 = __stdio_common_vfprintf(*puVar2,param_1,param_2,0,local_res18);
  return iVar1;
}

