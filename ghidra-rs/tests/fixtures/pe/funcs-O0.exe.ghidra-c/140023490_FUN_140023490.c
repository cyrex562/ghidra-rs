
ulonglong FUN_140023490(ulonglong param_1)

{
  char cVar1;
  byte bVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar4 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar3 = 0;
  if ((0x3fe < uVar4 && -1 < (longlong)param_1) &&
     (uVar3 = 0xffffffffffffffff, 0xffffff7f < uVar4 - 0x47f)) {
    uVar3 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
    cVar1 = (char)(param_1 >> 0x34);
    if (uVar4 < 0x433) {
      uVar3 = uVar3 >> (0x33U - cVar1 & 0x3f);
    }
    else {
      bVar2 = cVar1 + 0x4d;
      uVar3 = uVar3 << (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar3 = 0;
      }
    }
  }
  return uVar3;
}

