
undefined4 sqlite3_limit(long param_1,uint param_2,int param_3)

{
  undefined4 uVar1;
  
  if (0xb < param_2) {
    return 0xffffffff;
  }
  uVar1 = *(undefined4 *)(param_1 + 0x88 + (ulong)param_2 * 4);
  if (-1 < param_3) {
    if (*(int *)(&aHardLimit + (ulong)param_2 * 4) <= param_3) {
      param_3 = *(int *)(&aHardLimit + (ulong)param_2 * 4);
    }
    *(int *)(param_1 + 0x88 + (ulong)param_2 * 4) = param_3;
  }
  return uVar1;
}

