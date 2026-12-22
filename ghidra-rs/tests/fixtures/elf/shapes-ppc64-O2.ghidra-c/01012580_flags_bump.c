
ulong flags_bump(uint *param_1)

{
  uint uVar1;
  ulong uVar2;
  ulong uVar3;
  
  uVar1 = *param_1;
  uVar3 = (ulong)uVar1 + 0x10000;
  uVar2 = CONCAT44(uVar1,uVar1) & 0xfffffffff000ffff | uVar3 & 0xfff0000;
  if (0xfa00000 < (uVar3 & 0xfff0000)) {
    uVar2 = (ulong)uVar1 & 0x70000000 | uVar3 & 0xfff0000 | (ulong)uVar1 & 0xffff;
  }
  *param_1 = (uint)uVar2;
  return (uVar2 & 0xffffffff) >> 0x10 & 0xfff;
}

