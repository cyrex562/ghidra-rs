
long64 __cdecl __fixtfdi(float16 *param_1)

{
  ulonglong uVar1;
  long64 lVar2;
  byte bVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar4 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  if (uVar4 < 0x3fff) {
    return 0;
  }
  if (uVar4 - 0x403e < 0xffffffc1) {
    lVar2 = -0x8000000000000000;
    if (-1 < (longlong)uVar1) {
      lVar2 = 0x7fffffffffffffff;
    }
    return lVar2;
  }
  uVar5 = uVar1 & 0xffffffffffff | 0x1000000000000;
  bVar3 = 0x6f - (char)(uVar1 >> 0x30);
  uVar6 = uVar5 >> (bVar3 & 0x3f);
  if ((bVar3 & 0x40) == 0) {
    uVar6 = *(ulonglong *)param_1 >> (bVar3 & 0x3f) | uVar5 << 0x40 - (bVar3 & 0x3f);
  }
  uVar5 = -uVar6;
  if (-1 < (longlong)uVar1) {
    uVar5 = uVar6;
  }
  return uVar5;
}

