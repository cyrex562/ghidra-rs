
int FUN_140001ab0(int param_1)

{
  int iVar1;
  int local_28;
  int local_24;
  
  local_28 = 0;
  for (local_24 = param_1; local_24 < param_1 + 6; local_24 = local_24 + 1) {
    iVar1 = FUN_1400010d0(local_24);
    local_28 = local_28 + iVar1;
  }
  iVar1 = FUN_1400010a0(param_1 * 200 + 0x68);
  return local_28 + iVar1;
}

