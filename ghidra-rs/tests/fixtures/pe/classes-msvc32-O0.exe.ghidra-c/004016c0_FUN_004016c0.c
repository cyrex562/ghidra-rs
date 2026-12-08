
int __cdecl FUN_004016c0(int param_1)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  undefined8 uVar4;
  int local_38 [3];
  int local_2c [3];
  int local_20;
  int local_1c;
  int local_18;
  int local_14;
  void *local_10;
  undefined1 *puStack_c;
  uint local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004055d9;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  FUN_00402b70(local_2c,8);
  local_8 = 0;
  FUN_00402bc0(local_38,4);
  local_8 = CONCAT31(local_8._1_3_,1);
  for (local_14 = 0; local_14 < param_1 + 5; local_14 = local_14 + 1) {
    FUN_00404280(local_2c,local_14 * 3);
  }
  for (local_18 = 0; local_18 < 6; local_18 = local_18 + 1) {
    lVar3 = __allshl(0x21,local_18 >> 0x1f);
    FUN_004042d0(local_38,(int)lVar3,(int)((ulonglong)lVar3 >> 0x20));
  }
  iVar1 = FUN_00404230(local_2c);
  local_1c = FUN_00404230(local_2c);
  local_1c = iVar1 + local_1c;
  iVar1 = FUN_004043c0(local_2c);
  iVar1 = iVar1 + local_1c;
  iVar2 = FUN_00404370((int)local_2c);
  uVar4 = FUN_00404410(local_38);
  uVar4 = __allshr(0x20,(int)((ulonglong)uVar4 >> 0x20));
  local_20 = FUN_00404370((int)local_38);
  local_20 = iVar1 + iVar2 + (int)uVar4 + local_20;
  local_8 = local_8 & 0xffffff00;
  FUN_004031a0(local_38);
  local_8 = 0xffffffff;
  FUN_004031a0(local_2c);
  ExceptionList = local_10;
  return local_20;
}

