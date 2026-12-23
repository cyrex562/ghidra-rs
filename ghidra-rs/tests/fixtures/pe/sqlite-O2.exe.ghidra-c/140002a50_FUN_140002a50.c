
longlong FUN_140002a50(longlong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  longlong lVar3;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  lVar2 = -1;
  if (((int)uVar1 == 0) && (lVar2 = DAT_14011ea58, -1 < param_1)) {
    lVar3 = DAT_14011ea60;
    if (param_1 < DAT_14011ea60) {
      lVar3 = param_1;
    }
    if (param_1 == 0) {
      lVar3 = DAT_14011ea60;
    }
    if (DAT_14011ea60 < 1) {
      lVar3 = param_1;
    }
    DAT_14011ea68 = (uint)(lVar3 <= DAT_14011e7a0 && 0 < lVar3);
    DAT_14011ea58 = lVar3;
  }
  return lVar2;
}

