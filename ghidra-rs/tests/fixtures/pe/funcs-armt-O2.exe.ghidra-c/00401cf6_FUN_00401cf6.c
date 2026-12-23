
void FUN_00401cf6(undefined4 *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                 ushort param_5)

{
  *param_1 = param_3;
  param_1[1] = param_4;
  *(ushort *)(param_1 + 2) = param_5 ^ 0x8000;
  return;
}

