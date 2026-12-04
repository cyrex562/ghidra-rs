
ulonglong FUN_140023dc0(ulonglong *param_1)

{
  short sVar1;
  char cVar2;
  byte bVar3;
  byte bVar4;
  ulonglong uVar5;
  uint uVar6;
  
  sVar1 = (short)param_1[1];
  uVar6 = (int)sVar1 & 0x7fff;
  if (uVar6 < 0x3fff || sVar1 < 0) {
    uVar5 = 0;
  }
  else {
    uVar5 = 0xffffffffffffffff;
    if (0xffffff7f < uVar6 - 0x407f) {
      cVar2 = (char)param_1[1];
      if (uVar6 < 0x403e) {
        bVar4 = 0x3e - cVar2;
        bVar3 = bVar4 & 0x3f;
        uVar5 = *param_1 >> bVar3 | 0L << 0x40 - bVar3;
        if ((bVar4 & 0x40) != 0) {
          uVar5 = 0;
        }
      }
      else {
        bVar3 = cVar2 + 0x42;
        uVar5 = *param_1 << (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          uVar5 = 0;
        }
      }
    }
  }
  return uVar5;
}

