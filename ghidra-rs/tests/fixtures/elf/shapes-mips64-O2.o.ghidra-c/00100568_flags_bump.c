
undefined4 flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  ulong uVar3;
  
  uVar1 = *param_1;
  uVar3 = (long)(int)(uVar1 + 0x10) & 0xfff0;
  uVar2 = uVar1 & 0xffff000f;
  if (64000 < uVar3) {
    uVar2 = uVar1 & 0xffff000e;
  }
  *param_1 = (uint)uVar3 | uVar2;
  return (int)(uVar3 >> 4);
}

