
int __cdecl FUN_00401ae0(int param_1)

{
  uint uVar1;
  int *piVar2;
  int local_30 [3];
  int local_24;
  int local_20;
  int local_1c;
  uint local_18;
  int local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_0040565c;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  FUN_00402d90(local_30);
  local_8 = 0;
  for (local_14 = 0; local_14 < param_1 + 4; local_14 = local_14 + 1) {
    local_20 = local_14 * 5;
    FUN_00404320(local_30,&local_20);
  }
  local_1c = 0;
  local_18 = 0;
  while( true ) {
    uVar1 = FUN_00404390(local_30);
    if (uVar1 <= local_18) break;
    piVar2 = (int *)FUN_004034b0(local_30,local_18);
    local_1c = local_1c + *piVar2;
    local_18 = local_18 + 1;
  }
  local_24 = local_1c;
  local_8 = 0xffffffff;
  FUN_00403260(local_30);
  ExceptionList = local_10;
  return local_24;
}

