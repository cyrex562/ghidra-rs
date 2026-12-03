
ulonglong FUN_140024e70(ulonglong param_1)

{
  ulonglong uVar1;
  char cVar2;
  byte bVar3;
  ulonglong uVar4;
  uint uVar5;
  
  uVar5 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar1 = 0;
  if (0x3fe < uVar5) {
    if (uVar5 - 0x47e < 0xffffff81) {
      uVar1 = -(ulonglong)(-1 < (longlong)param_1);
    }
    else {
      uVar4 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
      cVar2 = (char)(param_1 >> 0x34);
      if (uVar5 < 0x433) {
        uVar4 = uVar4 >> (0x33U - cVar2 & 0x3f);
      }
      else {
        bVar3 = cVar2 + 0x4d;
        uVar4 = uVar4 << (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          uVar4 = 0;
        }
      }
      uVar1 = -uVar4;
      if (-1 < (longlong)param_1) {
        uVar1 = uVar4;
      }
    }
  }
  return uVar1;
}

