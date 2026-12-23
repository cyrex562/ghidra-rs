
void FUN_14002fee0(int *param_1)

{
  longlong lVar1;
  int iVar2;
  
  if (param_1 == (int *)0x0) {
    return;
  }
  *param_1 = *param_1 + -1;
  if (*param_1 != 0) {
    return;
  }
  lVar1 = *(longlong *)(param_1 + 4);
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)param_1);
      return;
    }
    if (param_1 < *(int **)(lVar1 + 0x1f0)) {
      if (param_1 < *(int **)(lVar1 + 0x1e0)) {
        if (param_1 < *(int **)(lVar1 + 0x1e8)) goto LAB_14002ff3b;
        *(undefined8 *)param_1 = *(undefined8 *)(lVar1 + 0x1c8);
        *(int **)(lVar1 + 0x1c8) = param_1;
      }
      else {
        *(undefined8 *)param_1 = *(undefined8 *)(lVar1 + 0x1d8);
        *(int **)(lVar1 + 0x1d8) = param_1;
      }
      return;
    }
  }
LAB_14002ff3b:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)();
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014002ff67. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

