
void FUN_140013e90(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  int iVar2;
  undefined8 uVar3;
  
  uVar3 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  lVar1 = DAT_14011eb60;
  if ((int)uVar3 == 0) {
    if (DAT_14011eb60 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(DAT_14011eb60);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar1);
    }
    DAT_14011eb60 = 0;
    DAT_14011eb58 = 0;
  }
  return;
}

