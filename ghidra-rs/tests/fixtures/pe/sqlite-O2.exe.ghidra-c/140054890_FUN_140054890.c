
uint FUN_140054890(longlong param_1,double *param_2,double param_3,longlong *param_4)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  
  *(longlong *)(param_1 + 0x10) = *(longlong *)(param_1 + 0x10) + 1;
  uVar2 = FUN_140008ab0(*(double **)(param_1 + 8),param_2,param_3,param_4);
  uVar3 = 0;
  if (uVar2 != 100) {
    uVar3 = FUN_140009ec0(*(longlong **)(param_1 + 8),(longlong *)param_2,param_3,param_4);
    *(undefined8 *)(param_1 + 8) = 0;
    FUN_140009ec0((longlong *)0x0,(longlong *)param_2,param_3,param_4);
    *(undefined8 *)(param_1 + 8) = 0;
    lVar1 = *(longlong *)(param_1 + 0x18);
    if (lVar1 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(lVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar1);
    }
    *(undefined8 *)(param_1 + 0x18) = 0;
    lVar1 = *(longlong *)(param_1 + 0x20);
    if (lVar1 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(lVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar1);
    }
    *(undefined8 *)(param_1 + 0x20) = 0;
  }
  return uVar3;
}

