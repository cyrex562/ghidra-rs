
void FUN_140030100(longlong *param_1)

{
  longlong lVar1;
  longlong *plVar2;
  int iVar3;
  
  lVar1 = *param_1;
  plVar2 = param_1 + 3;
  *(int *)plVar2 = (int)*plVar2 + -1;
  if ((int)*plVar2 != 0) {
    return;
  }
  plVar2 = (longlong *)param_1[2];
  FUN_1400301e0(lVar1,(undefined8 *)param_1[1]);
  if (plVar2 != (longlong *)0x0) {
    (**(code **)(*plVar2 + 0x20))(plVar2);
  }
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)param_1);
      return;
    }
    if (param_1 < *(longlong **)(lVar1 + 0x1f0)) {
      if (param_1 < *(longlong **)(lVar1 + 0x1e0)) {
        if (param_1 < *(longlong **)(lVar1 + 0x1e8)) goto LAB_14003017d;
        *param_1 = *(longlong *)(lVar1 + 0x1c8);
        *(longlong **)(lVar1 + 0x1c8) = param_1;
      }
      else {
        *param_1 = *(longlong *)(lVar1 + 0x1d8);
        *(longlong **)(lVar1 + 0x1d8) = param_1;
      }
      return;
    }
  }
LAB_14003017d:
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400301ab. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

