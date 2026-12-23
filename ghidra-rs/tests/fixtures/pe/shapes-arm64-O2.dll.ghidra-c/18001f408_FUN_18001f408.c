
ulonglong FUN_18001f408(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar3 = 0;
  if ((-1 < (longlong)param_2) && (uVar2 = (ushort)(param_2 >> 0x30), 0x3ffe < (uVar2 & 0x7fff))) {
    if (0xffffffbf < (uVar2 & 0x7fff) - 0x403f) {
      uVar4 = param_2 & 0xffffffffffff | 0x1000000000000;
      uVar1 = 0x6f - uVar2;
      uVar5 = (ulonglong)(uVar1 & 0x7f);
      uVar3 = uVar4 >> (uVar5 & 0x3f);
      if ((uVar1 & 0x40) == 0) {
        uVar3 = (uVar4 << 1) << ((ulonglong)(uVar2 - 0x70) & 0x3f) | param_1 >> (uVar5 & 0x3f);
      }
      return uVar3;
    }
    uVar3 = 0xffffffffffffffff;
  }
  return uVar3;
}

