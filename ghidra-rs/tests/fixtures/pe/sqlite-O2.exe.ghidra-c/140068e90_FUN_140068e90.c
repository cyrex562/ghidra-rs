
void FUN_140068e90(longlong *param_1,ulonglong param_2,ulonglong *param_3)

{
  uint uVar1;
  
  if (param_2 == 0) {
    FUN_14004ff90(*param_1,param_3);
    return;
  }
  *(ulonglong **)(param_2 + 0x40) = param_3;
  uVar1 = *(uint *)(param_2 + 4);
  *(uint *)(param_2 + 4) = uVar1 | 0x1000000;
  param_3[0xe] = param_2;
  if (((uVar1 & 2) != 0) && ((char)param_3[4] != -0x5b)) {
    FUN_1400117e0(param_1);
  }
  return;
}

