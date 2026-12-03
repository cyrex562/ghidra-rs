
ulonglong FUN_140022c90(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  
  uVar1 = param_1[1];
  uVar5 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar3 = 0;
  if ((0x3ffe < uVar5 && -1 < (longlong)uVar1) && (uVar3 = 0xffffffff, 0xffffffdf < uVar5 - 0x401f))
  {
    uVar2 = uVar1 & 0xffffffffffff | 0x1000000000000;
    bVar4 = 0x6f - (char)(uVar1 >> 0x30);
    uVar3 = uVar2 >> (bVar4 & 0x3f);
    if ((bVar4 & 0x40) == 0) {
      uVar3 = *param_1 >> (bVar4 & 0x3f) | uVar2 << 0x40 - (bVar4 & 0x3f);
    }
  }
  return uVar3;
}

