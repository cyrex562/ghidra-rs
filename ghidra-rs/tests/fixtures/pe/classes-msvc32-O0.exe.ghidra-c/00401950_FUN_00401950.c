
void FUN_00401950(int param_1)

{
  int local_1c;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004055f6;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  for (local_1c = param_1; local_1c < param_1 + 6; local_1c = local_1c + 1) {
    FUN_00401120(local_1c);
  }
  local_8 = 0;
  FUN_00401070(param_1 * 200 + 0x68);
  FUN_004019ef();
  return;
}

