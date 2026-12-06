
longlong FUN_140021c30(ulonglong param_1)

{
  byte bVar1;
  longlong lVar2;
  
  if (param_1 == 0) {
    return 0;
  }
  lVar2 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  bVar1 = 0x70 - (char)lVar2;
  lVar2 = param_1 << (bVar1 & 0x3f);
  if ((bVar1 & 0x40) != 0) {
    lVar2 = 0;
  }
  return lVar2;
}

