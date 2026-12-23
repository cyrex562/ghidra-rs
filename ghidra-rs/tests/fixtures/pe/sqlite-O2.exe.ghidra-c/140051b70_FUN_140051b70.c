
void FUN_140051b70(undefined8 *param_1)

{
  longlong lVar1;
  int iVar2;
  
  FUN_140051c20(param_1);
  lVar1 = param_1[1];
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)param_1);
      return;
    }
    if (param_1 < *(undefined8 **)(lVar1 + 0x1f0)) {
      if (param_1 < *(undefined8 **)(lVar1 + 0x1e0)) {
        if (param_1 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_140051bbf;
        *param_1 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined8 **)(lVar1 + 0x1c8) = param_1;
      }
      else {
        *param_1 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined8 **)(lVar1 + 0x1d8) = param_1;
      }
      return;
    }
  }
LAB_140051bbf:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140051beb. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

