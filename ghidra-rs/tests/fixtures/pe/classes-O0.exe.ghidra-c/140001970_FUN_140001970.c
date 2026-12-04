
int FUN_140001970(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int local_14;
  int local_10;
  
  local_10 = 0;
  for (local_14 = param_1; local_14 < param_1 + 6; local_14 = local_14 + 1) {
    iVar1 = FUN_140001f40(local_14,param_2,param_3,param_4);
    local_10 = iVar1 + local_10;
  }
  iVar1 = FUN_140001fe0(param_1 * 200 + 0x68,param_2,param_3,param_4);
  return iVar1 + local_10;
}

