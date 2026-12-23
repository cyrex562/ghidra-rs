
int printf(char *param_1)

{
  int iVar1;
  ulong64 *puVar2;
  undefined8 uVar3;
  ulong64 uVar4;
  undefined1 local_38 [56];
  
  puVar2 = __local_stdio_printf_options();
  uVar4 = *puVar2;
  uVar3 = __acrt_iob_func(1);
  iVar1 = __stdio_common_vfprintf(uVar4,uVar3,param_1,0,local_38);
  return iVar1;
}

