
ulonglong FUN_140031c50(ulonglong *param_1)

{
  short sVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  byte bVar5;
  
  sVar1 = (short)param_1[1];
  if (((int)sVar1 & 0x7fffU) < 0x3fff) {
    return 0;
  }
  if (((int)sVar1 & 0x7fffU) - 0x403e < 0xffffffc1) {
    uVar3 = 0x8000000000000000;
    if (-1 < sVar1) {
      uVar3 = 0x7fffffffffffffff;
    }
    return uVar3;
  }
  bVar5 = 0x3e - (char)param_1[1];
  bVar2 = bVar5 & 0x3f;
  uVar3 = *param_1 >> bVar2 | 0L << 0x40 - bVar2;
  if ((bVar5 & 0x40) != 0) {
    uVar3 = 0;
  }
  uVar4 = -uVar3;
  if (-1 < sVar1) {
    uVar4 = uVar3;
  }
  return uVar4;
}

