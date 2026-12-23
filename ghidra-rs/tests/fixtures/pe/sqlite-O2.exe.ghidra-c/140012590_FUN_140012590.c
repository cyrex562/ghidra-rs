
uint FUN_140012590(longlong *param_1,longlong *param_2,double param_3,longlong *param_4)

{
  longlong *plVar1;
  longlong lVar2;
  int iVar3;
  uint uVar4;
  
  if (param_1 == (longlong *)0x0) {
    return 0;
  }
  plVar1 = (longlong *)param_1[3];
  lVar2 = param_1[4];
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)param_1);
      param_2 = param_1;
      goto LAB_140012616;
    }
    if (param_1 < *(longlong **)(lVar2 + 0x1f0)) {
      if (*(longlong **)(lVar2 + 0x1e0) <= param_1) {
        param_2 = *(longlong **)(lVar2 + 0x1d8);
        *param_1 = (longlong)param_2;
        *(longlong **)(lVar2 + 0x1d8) = param_1;
        goto LAB_140012616;
      }
      if (*(longlong **)(lVar2 + 0x1e8) <= param_1) {
        param_2 = *(longlong **)(lVar2 + 0x1c8);
        *param_1 = (longlong)param_2;
        *(longlong **)(lVar2 + 0x1c8) = param_1;
        goto LAB_140012616;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)();
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_1);
LAB_140012616:
  uVar4 = FUN_140009ec0(plVar1,param_2,param_3,param_4);
  return uVar4;
}

