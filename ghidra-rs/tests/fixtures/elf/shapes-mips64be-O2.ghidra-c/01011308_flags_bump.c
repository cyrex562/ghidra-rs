
undefined4 flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  ulong uVar3;
  
  uVar1 = *param_1;
  uVar3 = (long)(int)(uVar1 + 0x10000) & 0xfff0000;
  uVar2 = uVar1 & 0xf000ffff;
  if (0xfa00000 < uVar3) {
    uVar2 = uVar1 & 0x7000ffff;
  }
  *param_1 = (uint)uVar3 | uVar2;
  return (int)(uVar3 >> 0x10);
}

