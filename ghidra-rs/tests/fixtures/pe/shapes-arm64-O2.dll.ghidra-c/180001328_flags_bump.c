
uint flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
                    /* 0x1328  12  flags_bump */
  uVar2 = *param_1;
  uVar1 = uVar2 + 0x10 & 0xfff0;
  uVar3 = uVar2 & 0xffff000e;
  if (uVar1 < 0xfa01) {
    uVar3 = uVar2 & 0xffff000f;
  }
  *param_1 = uVar1 | uVar3;
  return uVar1 >> 4;
}

