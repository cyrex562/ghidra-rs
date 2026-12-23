
ulonglong FUN_140020c1c(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  uint uVar2;
  ushort uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar3 = (ushort)(param_2 >> 0x30);
  if ((uVar3 & 0x7fff) < 0x3fff) {
    return 0;
  }
  if ((uVar3 & 0x7fff) - 0x403e < 0xffffffc1) {
    return (longlong)param_2 >> 0x3f ^ 0x7fffffffffffffff;
  }
  uVar4 = param_2 & 0xffffffffffff | 0x1000000000000;
  uVar2 = 0x6f - uVar3;
  uVar5 = (ulonglong)(uVar2 & 0x7f);
  uVar1 = uVar4 >> (uVar5 & 0x3f);
  if ((uVar2 & 0x40) == 0) {
    uVar1 = (uVar4 << 1) << ((ulonglong)(uVar3 - 0x70) & 0x3f) | param_1 >> (uVar5 & 0x3f);
  }
  uVar4 = -uVar1;
  if (-1 < (longlong)param_2) {
    uVar4 = uVar1;
  }
  return uVar4;
}

