
void __cdecl FUN_00401c90(int param_1)

{
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  puStack_c = &LAB_00403560;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  local_8 = 0;
  FUN_004019f0(param_1);
  ExceptionList = local_10;
  return;
}

