
longlong FUN_140002b50(longlong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  undefined8 uVar2;
  longlong lVar3;
  
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  lVar3 = -1;
  lVar1 = DAT_14011ea60;
  if ((((int)uVar2 == 0) && (lVar3 = DAT_14011ea60, -1 < param_1)) &&
     (lVar1 = param_1, param_1 < DAT_14011ea58 || DAT_14011ea58 == 0)) {
    DAT_14011ea58 = param_1;
    lVar1 = param_1;
  }
  DAT_14011ea60 = lVar1;
  return lVar3;
}

