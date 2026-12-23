
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140016ae0(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  int iVar2;
  undefined8 uVar3;
  
  if (DAT_14011cb7c != 0) {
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
    DAT_14011cb7c = 0;
  }
  if (DAT_14011cb8c != 0) {
    if (DAT_14011cae8 != (code *)0x0) {
      (*DAT_14011cae8)(DAT_14011cad8);
    }
    DAT_14011cb8c = 0;
  }
  if (DAT_14011cb88 != 0) {
    if (DAT_14011ca78 != (code *)0x0) {
      (*DAT_14011ca78)(DAT_14011ca80);
    }
    DAT_14011ea60 = 0;
    _DAT_14011ea68 = 0;
    _DAT_14011ea50 = 0;
    DAT_14011ea58 = 0;
    DAT_14011cb88 = 0;
    DAT_14011e950 = 0;
    DAT_14011e958 = 0;
  }
  if (DAT_14011cb84 != 0) {
    DAT_14011cb84 = 0;
  }
  return 0;
}

