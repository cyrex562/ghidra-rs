
void FUN_004019f0(int param_1)

{
  uint uStack_30;
  undefined1 local_20 [12];
  undefined1 *local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  puStack_c = &LAB_00403540;
  local_10 = ExceptionList;
  uStack_30 = DAT_00406040 ^ (uint)(local_20 + 0x1c);
  local_14 = (undefined1 *)&uStack_30;
  ExceptionList = &local_10;
  local_8 = 0;
  if (param_1 % 5 == 4) {
    FUN_00401440(local_20,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    _CxxThrowException(local_20,(ThrowInfo *)&DAT_00404cd8);
  }
  local_14 = (undefined1 *)&uStack_30;
  FUN_00401a6d();
  return;
}

