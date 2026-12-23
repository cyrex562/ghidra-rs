
long64 __cdecl __fixsfdi(float param_1)

{
  uint uVar1;
  long64 lVar2;
  ulonglong uVar3;
  char cVar4;
  uint uVar5;
  ulonglong uVar6;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x7f) {
    return 0;
  }
  if (uVar1 - 0xbe < 0xffffffc1) {
    lVar2 = -0x8000000000000000;
    if (-1 < (int)param_1) {
      lVar2 = 0x7fffffffffffffff;
    }
    return lVar2;
  }
  uVar5 = (uint)param_1 & 0x7fffff | 0x800000;
  cVar4 = (char)((uint)param_1 >> 0x17);
  if (uVar1 < 0x96) {
    uVar6 = (ulonglong)(uVar5 >> (0x16U - cVar4 & 0x1f));
  }
  else {
    uVar6 = (ulonglong)uVar5 << (cVar4 + 0x2aU & 0x3f);
  }
  uVar3 = -uVar6;
  if (-1 < (int)param_1) {
    uVar3 = uVar6;
  }
  return uVar3;
}

