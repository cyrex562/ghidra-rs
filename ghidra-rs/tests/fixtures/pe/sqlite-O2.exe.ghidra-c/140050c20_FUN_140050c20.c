
void FUN_140050c20(longlong param_1,ulonglong *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  
  if ((int *)param_2[1] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[1]);
  }
  if ((undefined8 *)param_2[2] != (undefined8 *)0x0) {
    FUN_140050200(param_1,(undefined8 *)param_2[2],1);
  }
  puVar1 = (undefined8 *)*param_2;
  if (puVar1 == (undefined8 *)0x0) {
    return;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
      return;
    }
    if (puVar1 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050ca2;
        *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar1;
      }
      else {
        *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar1;
      }
      return;
    }
  }
LAB_140050ca2:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(puVar1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140050ccf. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar1);
  return;
}

