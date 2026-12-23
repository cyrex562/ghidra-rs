
int __cdecl __fixtfsi(float16 *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  ulonglong uVar5;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar4 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar2 = 0;
  if (0x3ffe < uVar4) {
    if (uVar4 - 0x401e < 0xffffffe1) {
      return ((longlong)uVar1 < 0) + 0x7fffffff;
    }
    uVar5 = uVar1 & 0xffffffffffff | 0x1000000000000;
    bVar3 = 0x6f - (char)(uVar1 >> 0x30);
    uVar4 = (uint)(uVar5 >> (bVar3 & 0x3f));
    if ((bVar3 & 0x40) == 0) {
      uVar4 = (uint)(*(ulonglong *)param_1 >> (bVar3 & 0x3f)) |
              (uint)(uVar5 << 0x40 - (bVar3 & 0x3f));
    }
    uVar2 = -uVar4;
    if (-1 < (longlong)uVar1) {
      uVar2 = uVar4;
    }
  }
  return uVar2;
}

