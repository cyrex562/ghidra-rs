
int __cdecl printf(char *param_1)

{
  undefined4 uVar1;
  ulong64 uVar2;
  ulong64 *puVar3;
  undefined4 uVar4;
  int iVar5;
  undefined1 uStack00000008;
  
  puVar3 = __local_stdio_printf_options();
  uVar2 = *puVar3;
  uVar1 = *(undefined4 *)((int)puVar3 + 4);
  uVar4 = ___acrt_iob_func(1);
  iVar5 = ___stdio_common_vfprintf((int)uVar2,uVar1,uVar4,param_1,0,&uStack00000008);
  return iVar5;
}

