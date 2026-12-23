
void FUN_1002a0b0(uint param_1,int param_2,undefined4 *param_3)

{
  *param_3 = 0;
  if (((0x7fffffff < param_1) && (param_2 == -0x80000000)) ||
     ((int)((ulonglong)((longlong)(int)param_1 * (longlong)param_2) >> 0x20) !=
      (int)(param_2 * param_1) >> 0x1f)) {
    *param_3 = 1;
  }
  return;
}

