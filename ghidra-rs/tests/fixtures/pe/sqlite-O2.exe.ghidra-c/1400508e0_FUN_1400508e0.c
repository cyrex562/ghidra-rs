
void FUN_1400508e0(longlong param_1,int *param_2)

{
  int iVar1;
  ulonglong *puVar2;
  longlong lVar3;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  if (0 < *param_2) {
    puVar2 = (ulonglong *)(param_2 + 4);
    lVar3 = 0;
    do {
      FUN_140050c20(param_1,puVar2);
      lVar3 = lVar3 + 1;
      puVar2 = puVar2 + 6;
    } while (lVar3 < *param_2);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1f0)) {
      if (param_2 < *(int **)(param_1 + 0x1e0)) {
        if (param_2 < *(int **)(param_1 + 0x1e8)) goto LAB_14005096a;
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(int **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(int **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_14005096a:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014005099a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

