
uint __cdecl __fixunstfsi(float16 *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  uVar5 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar2 = 0;
  if ((0x3ffe < uVar5 && -1 < (longlong)uVar1) && (uVar2 = 0xffffffff, 0xffffffdf < uVar5 - 0x401f))
  {
    uVar3 = uVar1 & 0xffffffffffff | 0x1000000000000;
    bVar4 = 0x6f - (char)(uVar1 >> 0x30);
    uVar2 = (uint)(uVar3 >> (bVar4 & 0x3f));
    if ((bVar4 & 0x40) == 0) {
      uVar2 = (uint)(*(ulonglong *)param_1 >> (bVar4 & 0x3f)) |
              (uint)(uVar3 << 0x40 - (bVar4 & 0x3f));
    }
  }
  return uVar2;
}

