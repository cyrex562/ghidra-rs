
undefined8 FUN_140013d80(ulonglong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  uVar5 = param_1;
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  lVar4 = DAT_14011eb60;
  uVar1 = DAT_14011eb58;
  if ((int)uVar2 == 0) {
    if ((ulonglong)DAT_14011eb58 != 0) {
      uVar5 = 0;
      do {
        if (*(ulonglong *)(DAT_14011eb60 + uVar5 * 8) == param_1) {
          if (DAT_14011eb58 != (uint)uVar5) {
            return 0;
          }
          break;
        }
        uVar5 = uVar5 + 1;
      } while (DAT_14011eb58 != uVar5);
    }
    uVar3 = FUN_1400020d0(uVar5,param_2,param_3,param_4);
    uVar2 = 7;
    if ((int)uVar3 == 0) {
      lVar4 = FUN_140002de0(lVar4,(ulonglong)(uVar1 + 1) << 3);
      uVar2 = 7;
      if (lVar4 != 0) {
        DAT_14011eb60 = lVar4;
        *(ulonglong *)(lVar4 + (ulonglong)DAT_14011eb58 * 8) = param_1;
        DAT_14011eb58 = DAT_14011eb58 + 1;
        uVar2 = 0;
      }
    }
  }
  return uVar2;
}

