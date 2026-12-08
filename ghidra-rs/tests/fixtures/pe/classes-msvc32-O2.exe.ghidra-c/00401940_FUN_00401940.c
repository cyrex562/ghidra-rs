
int __cdecl FUN_00401940(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_00403520;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  iVar2 = 0;
  iVar3 = param_1;
  if (param_1 < param_1 + 6) {
    do {
      iVar1 = FUN_00401c90(iVar3);
      iVar3 = iVar3 + 1;
      iVar2 = iVar2 + iVar1;
    } while (iVar3 < param_1 + 6);
  }
  local_8 = 0;
  iVar3 = FUN_004019f0(param_1 * 200 + 0x68);
  ExceptionList = local_10;
  return iVar2 + iVar3;
}

