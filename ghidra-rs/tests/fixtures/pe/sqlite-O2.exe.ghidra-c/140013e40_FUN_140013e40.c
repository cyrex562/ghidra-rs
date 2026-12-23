
undefined8 FUN_140013e40(longlong param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  uVar3 = (ulonglong)DAT_14011eb58;
  do {
    if ((int)uVar3 < 1) {
      return 0;
    }
    uVar1 = uVar3 - 1;
    lVar2 = uVar3 * 8;
    uVar3 = uVar1;
  } while (*(longlong *)(DAT_14011eb60 + -8 + lVar2) != param_1);
  DAT_14011eb58 = DAT_14011eb58 - 1;
  *(undefined8 *)(DAT_14011eb60 + uVar1 * 8) =
       *(undefined8 *)(DAT_14011eb60 + (ulonglong)DAT_14011eb58 * 8);
  return 1;
}

