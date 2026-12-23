
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 * FUN_1400298a0(int param_1)

{
  bool bVar1;
  undefined8 *puVar2;
  int iVar3;
  undefined8 *puVar4;
  longlong lVar5;
  
  if ((DAT_14011eaf4 < param_1) || (DAT_14011eb18 == (undefined8 *)0x0)) {
    lVar5 = (longlong)param_1;
    puVar4 = (undefined8 *)FUN_140002c10(lVar5);
    if (puVar4 == (undefined8 *)0x0) {
      puVar4 = (undefined8 *)0x0;
      puVar2 = DAT_14011eb18;
    }
    else {
      iVar3 = (*DAT_14011ca60)(puVar4);
      if (DAT_14011e828 < lVar5) {
        DAT_14011e828 = lVar5;
      }
      _DAT_14011e7b0 = iVar3 + _DAT_14011e7b0;
      if (DAT_14011e800 < _DAT_14011e7b0) {
        DAT_14011e800 = _DAT_14011e7b0;
      }
      puVar2 = DAT_14011eb18;
    }
  }
  else {
    iVar3 = DAT_14011eb20 + -1;
    DAT_14011eb24 = (uint)(DAT_14011eb20 <= DAT_14011eafc);
    if (DAT_14011e828 < param_1) {
      DAT_14011e828 = (longlong)param_1;
    }
    lVar5 = DAT_14011e7a8 + 1;
    bVar1 = DAT_14011e7f8 <= DAT_14011e7a8;
    puVar4 = DAT_14011eb18;
    DAT_14011e7a8 = lVar5;
    puVar2 = (undefined8 *)*DAT_14011eb18;
    DAT_14011eb20 = iVar3;
    if (bVar1) {
      DAT_14011e7f8 = lVar5;
    }
  }
  DAT_14011eb18 = puVar2;
  return puVar4;
}

