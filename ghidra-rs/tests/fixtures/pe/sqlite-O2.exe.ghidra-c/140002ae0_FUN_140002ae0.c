
void FUN_140002ae0(ulonglong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  ulonglong uVar2;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar1 == 0) {
    uVar2 = 0;
    if (0 < (int)param_1) {
      uVar2 = param_1 & 0xffffffff;
    }
    DAT_14011ea58 = DAT_14011ea60;
    if ((longlong)uVar2 < (longlong)DAT_14011ea60) {
      DAT_14011ea58 = uVar2;
    }
    if ((int)param_1 < 1) {
      DAT_14011ea58 = DAT_14011ea60;
    }
    if ((longlong)DAT_14011ea60 < 1) {
      DAT_14011ea58 = uVar2;
    }
    DAT_14011ea68 = (uint)((longlong)DAT_14011ea58 <= DAT_14011e7a0 && 0 < (longlong)DAT_14011ea58);
  }
  return;
}

