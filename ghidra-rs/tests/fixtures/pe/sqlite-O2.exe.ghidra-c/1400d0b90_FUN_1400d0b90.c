
void FUN_1400d0b90(longlong param_1,longlong param_2)

{
  int *piVar1;
  int iVar2;
  
  piVar1 = *(int **)(param_2 + 0x40);
  if (piVar1 == (int *)0x0) {
    return;
  }
  *piVar1 = *piVar1 + -1;
  if (*piVar1 != 0) {
    return;
  }
  (**(code **)(piVar1 + 2))(*(undefined8 *)(piVar1 + 4));
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)piVar1);
      return;
    }
    if (piVar1 < *(int **)(param_1 + 0x1f0)) {
      if (piVar1 < *(int **)(param_1 + 0x1e0)) {
        if (piVar1 < *(int **)(param_1 + 0x1e8)) goto LAB_1400d0bfb;
        *(undefined8 *)piVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(int **)(param_1 + 0x1c8) = piVar1;
      }
      else {
        *(undefined8 *)piVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(int **)(param_1 + 0x1d8) = piVar1;
      }
      return;
    }
  }
LAB_1400d0bfb:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(piVar1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400d0c28. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(piVar1);
  return;
}

