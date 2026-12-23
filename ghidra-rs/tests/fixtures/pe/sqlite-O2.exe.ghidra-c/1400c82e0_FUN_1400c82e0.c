
void FUN_1400c82e0(undefined8 *param_1)

{
  longlong lVar1;
  int iVar2;
  longlong *plVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar3 = (longlong *)FUN_14000e330((longlong)param_1,0);
  }
  else {
    plVar3 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar3 != (longlong *)0x0) {
    FUN_1400c4630(param_1,plVar3);
    lVar1 = plVar3[5];
    if (lVar1 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(lVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x0001400c8357. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_14011ca50)(lVar1);
      return;
    }
  }
  return;
}

