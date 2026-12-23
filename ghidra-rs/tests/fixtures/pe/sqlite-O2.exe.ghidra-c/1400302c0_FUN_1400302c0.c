
void FUN_1400302c0(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  int iVar4;
  
  lVar1 = *param_1;
  FUN_140001be0(lVar1,(longlong)param_1);
  lVar2 = param_1[1];
  lVar3 = param_1[2];
  if (lVar2 == 0) {
    *(longlong *)(lVar1 + 8) = lVar3;
  }
  else {
    *(longlong *)(lVar2 + 0x10) = lVar3;
  }
  if (lVar3 != 0) {
    *(longlong *)(lVar3 + 8) = lVar2;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x5606c3c8;
  *param_1 = 0;
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)param_1);
      return;
    }
    if (param_1 < *(longlong **)(lVar1 + 0x1f0)) {
      if (param_1 < *(longlong **)(lVar1 + 0x1e0)) {
        if (param_1 < *(longlong **)(lVar1 + 0x1e8)) goto LAB_14003034c;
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
LAB_14003034c:
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140030379. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

