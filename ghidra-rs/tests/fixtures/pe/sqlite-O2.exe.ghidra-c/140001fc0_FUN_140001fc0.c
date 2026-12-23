
void FUN_140001fc0(longlong param_1,undefined8 *param_2)

{
  int iVar1;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140002009;
        *param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_140002009:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000203b. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

