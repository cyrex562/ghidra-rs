
long64 __cdecl __fixxfdi(float10 *param_1)

{
  short sVar1;
  byte bVar2;
  long64 lVar3;
  ulonglong uVar4;
  byte bVar5;
  ulonglong uVar6;
  
  sVar1 = *(short *)((longlong)param_1 + 8);
  if (((int)sVar1 & 0x7fffU) < 0x3fff) {
    return 0;
  }
  if (((int)sVar1 & 0x7fffU) - 0x403e < 0xffffffc1) {
    lVar3 = -0x8000000000000000;
    if (-1 < sVar1) {
      lVar3 = 0x7fffffffffffffff;
    }
    return lVar3;
  }
  bVar5 = 0x3e - (char)sVar1;
  bVar2 = bVar5 & 0x3f;
  uVar6 = *(ulonglong *)param_1 >> bVar2 | 0L << 0x40 - bVar2;
  if ((bVar5 & 0x40) != 0) {
    uVar6 = 0;
  }
  uVar4 = -uVar6;
  if (-1 < sVar1) {
    uVar4 = uVar6;
  }
  return uVar4;
}

