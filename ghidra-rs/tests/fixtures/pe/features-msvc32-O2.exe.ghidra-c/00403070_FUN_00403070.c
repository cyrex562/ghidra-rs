
undefined4 __cdecl FUN_00403070(int param_1)

{
  uint uVar1;
  void *local_14;
  code *pcStack_10;
  uint local_c;
  undefined4 local_8;
  
  pcStack_10 = __except_handler4;
  local_14 = ExceptionList;
  local_c = DAT_00405040 ^ 0x404720;
  ExceptionList = &local_14;
  local_8 = 0;
  uVar1 = FUN_00402ef0(0x400000,param_1 - 0x400000);
  if ((uVar1 == 0) || (*(int *)(uVar1 + 0x24) < 0)) {
    ExceptionList = local_14;
    return uVar1 & 0xffffff00;
  }
  ExceptionList = local_14;
  return CONCAT31((int3)(uVar1 >> 8),1);
}

