
int __cdecl
FUN_00401580(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined1 param_4)

{
  uint *puVar1;
  int iVar2;
  undefined4 uVar3;
  undefined1 *puVar4;
  
  puVar4 = &param_4;
  uVar3 = 0;
  puVar1 = (uint *)FUN_00401040();
  iVar2 = __stdio_common_vsprintf(*puVar1 | 2,puVar1[1],param_1,param_2,param_3,uVar3,puVar4);
  if (iVar2 < 0) {
    iVar2 = -1;
  }
  return iVar2;
}

