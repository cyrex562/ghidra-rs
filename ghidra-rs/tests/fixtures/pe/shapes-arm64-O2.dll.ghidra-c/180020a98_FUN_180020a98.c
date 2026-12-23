
uint FUN_180020a98(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar3 = (ushort)(param_2 >> 0x30);
  if ((uVar3 & 0x7fff) < 0x3fff) {
    return 0;
  }
  if ((uVar3 & 0x7fff) - 0x401e < 0xffffffe1) {
    return (uint)((longlong)param_2 >> 0x3f) ^ 0x7fffffff;
  }
  uVar4 = param_2 & 0xffffffffffff | 0x1000000000000;
  uVar2 = 0x6f - uVar3;
  uVar5 = (ulonglong)(uVar2 & 0x7f);
  uVar1 = (uint)(uVar4 >> (uVar5 & 0x3f));
  if ((uVar2 & 0x40) == 0) {
    uVar1 = (uint)((uVar4 << 1) << ((ulonglong)(uVar3 - 0x70) & 0x3f)) |
            (uint)(param_1 >> (uVar5 & 0x3f));
  }
  uVar2 = -uVar1;
  if (-1 < (longlong)param_2) {
    uVar2 = uVar1;
  }
  return uVar2;
}

