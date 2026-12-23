
void FUN_1400301e0(longlong param_1,undefined8 *param_2)

{
  int *piVar1;
  int iVar2;
  
  piVar1 = (int *)(param_2 + 2);
  *piVar1 = *piVar1 + -1;
  if (*piVar1 != 0) {
    return;
  }
  if ((code *)param_2[4] != (code *)0x0) {
    (*(code *)param_2[4])(param_2[3]);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_14003024f;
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
LAB_14003024f:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140030282. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

