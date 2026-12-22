
ulong flags_bump(uint *param_1)

{
  uint uVar1;
  ulong uVar2;
  ulong uVar3;
  
  uVar1 = *param_1;
  uVar3 = (ulong)uVar1 + 0x10;
  uVar2 = CONCAT44(uVar1,uVar1) & 0xffffffffffff000f | uVar3 & 0xfff0;
  if (64000 < (uVar3 & 0xfff0)) {
    uVar2 = (ulong)uVar1 & 0xffff0000 | uVar3 & 0xfff0 | (ulong)uVar1 & 0xe;
  }
  *param_1 = (uint)uVar2;
  return (uVar2 & 0xffffffff) >> 4 & 0xfff;
}

