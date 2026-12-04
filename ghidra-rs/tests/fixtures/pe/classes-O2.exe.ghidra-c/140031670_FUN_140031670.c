
ulonglong FUN_140031670(ulonglong *param_1)

{
  ulonglong uVar1;
  byte bVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar1 = param_1[1];
  uVar3 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar4 = 0;
  if (0x3ffe < uVar3) {
    if (uVar3 - 0x401e < 0xffffffe1) {
      return (ulonglong)(((longlong)uVar1 < 0) + 0x7fffffff);
    }
    uVar4 = uVar1 & 0xffffffffffff | 0x1000000000000;
    bVar2 = 0x6f - (char)(uVar1 >> 0x30);
    uVar5 = uVar4 >> (bVar2 & 0x3f);
    if ((bVar2 & 0x40) == 0) {
      uVar5 = *param_1 >> (bVar2 & 0x3f) | uVar4 << 0x40 - (bVar2 & 0x3f);
    }
    uVar4 = (ulonglong)(uint)-(int)uVar5;
    if (-1 < (longlong)uVar1) {
      uVar4 = uVar5 & 0xffffffff;
    }
  }
  return uVar4;
}

