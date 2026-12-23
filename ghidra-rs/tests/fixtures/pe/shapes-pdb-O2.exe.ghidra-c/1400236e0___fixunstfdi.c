
ulong64 __cdecl __fixunstfdi(float16 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  byte bVar4;
  uint uVar5;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar5 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  if (uVar5 < 0x3fff || (longlong)uVar1 < 0) {
    return 0;
  }
  uVar3 = 0xffffffffffffffff;
  if (0xffffffbf < uVar5 - 0x403f) {
    uVar2 = uVar1 & 0xffffffffffff | 0x1000000000000;
    bVar4 = 0x6f - (char)(uVar1 >> 0x30);
    uVar3 = uVar2 >> (bVar4 & 0x3f);
    if ((bVar4 & 0x40) == 0) {
      uVar3 = *(ulonglong *)param_1 >> (bVar4 & 0x3f) | uVar2 << 0x40 - (bVar4 & 0x3f);
    }
  }
  return uVar3;
}

