
uint flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = *param_1;
  uVar3 = uVar2 + 0x10 & 0xfff0;
  uVar1 = uVar2 & 0xffff000f;
  if (64000 < uVar3) {
    uVar1 = uVar2 & 0xffff000e;
  }
  *param_1 = uVar3 | uVar1;
  return uVar3 >> 4;
}

