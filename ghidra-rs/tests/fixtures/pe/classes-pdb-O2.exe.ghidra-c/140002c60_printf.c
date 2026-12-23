
int __cdecl printf(char *param_1)

{
  ulong64 uVar1;
  int iVar2;
  ulong64 *puVar3;
  undefined8 uVar4;
  undefined1 local_res10 [24];
  
  puVar3 = __local_stdio_printf_options();
  uVar1 = *puVar3;
  uVar4 = __acrt_iob_func(1);
  iVar2 = __stdio_common_vfprintf(uVar1,uVar4,param_1,0,local_res10);
  return iVar2;
}

