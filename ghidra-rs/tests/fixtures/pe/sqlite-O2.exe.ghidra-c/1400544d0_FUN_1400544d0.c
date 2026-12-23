
undefined8 FUN_1400544d0(longlong param_1,longlong *param_2,double param_3,longlong *param_4)

{
  longlong lVar1;
  int iVar2;
  
  FUN_140009ec0(*(longlong **)(param_1 + 8),param_2,param_3,param_4);
  *(undefined8 *)(param_1 + 8) = 0;
  lVar1 = *(longlong *)(param_1 + 0x18);
  if (lVar1 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(lVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar1);
  }
  *(undefined8 *)(param_1 + 0x18) = 0;
  lVar1 = *(longlong *)(param_1 + 0x20);
  if (lVar1 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(lVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar1);
  }
  *(undefined8 *)(param_1 + 0x20) = 0;
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_1);
  return 0;
}

