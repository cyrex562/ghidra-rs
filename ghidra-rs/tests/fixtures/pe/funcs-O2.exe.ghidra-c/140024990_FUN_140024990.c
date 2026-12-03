
ulonglong FUN_140024990(ulonglong *param_1)

{
  short sVar1;
  byte bVar2;
  uint uVar3;
  ulonglong uVar4;
  char cVar5;
  byte bVar6;
  ulonglong uVar7;
  
  sVar1 = (short)param_1[1];
  uVar3 = (int)sVar1 & 0x7fff;
  if (uVar3 < 0x3fff) {
    uVar4 = 0;
  }
  else if (uVar3 - 0x407e < 0xffffff81) {
    uVar4 = -(ulonglong)(-1 < sVar1);
  }
  else {
    cVar5 = (char)param_1[1];
    if (uVar3 < 0x403e) {
      bVar2 = 0x3e - cVar5;
      bVar6 = bVar2 & 0x3f;
      uVar7 = *param_1 >> bVar6 | 0L << 0x40 - bVar6;
      if ((bVar2 & 0x40) != 0) {
        uVar7 = 0;
      }
    }
    else {
      bVar6 = cVar5 + 0x42;
      uVar7 = *param_1 << (bVar6 & 0x3f);
      if ((bVar6 & 0x40) != 0) {
        uVar7 = 0;
      }
    }
    uVar4 = -uVar7;
    if (-1 < sVar1) {
      uVar4 = uVar7;
    }
  }
  return uVar4;
}

