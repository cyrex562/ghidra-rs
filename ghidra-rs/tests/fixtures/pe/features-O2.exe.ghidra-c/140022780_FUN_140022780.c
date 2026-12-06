
longlong FUN_140022780(ulonglong param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  byte bVar3;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar1 = -param_1;
  if ((longlong)-param_1 < 0) {
    uVar1 = param_1;
  }
  lVar2 = 0x3f;
  if (uVar1 != 0) {
    for (; uVar1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  bVar3 = 0x70 - (char)lVar2;
  lVar2 = uVar1 << (bVar3 & 0x3f);
  if ((bVar3 & 0x40) != 0) {
    lVar2 = 0;
  }
  return lVar2;
}

