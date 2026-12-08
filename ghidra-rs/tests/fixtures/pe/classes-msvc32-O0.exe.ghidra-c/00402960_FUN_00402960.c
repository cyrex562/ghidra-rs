
int __cdecl FUN_00402960(undefined4 param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 uStack_8;
  
  uStack_8 = 0xffffffff;
  puStack_c = &LAB_0040574d;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  iVar1 = FUN_004025b0(&param_1);
  iVar2 = FUN_004025b0(&param_2);
  uVar3 = FUN_004021d0(param_3);
  FUN_004021e0(iVar1,iVar2,(char)uVar3);
  ExceptionList = local_10;
  return param_3 + (iVar2 - iVar1 >> 2) * 4;
}

