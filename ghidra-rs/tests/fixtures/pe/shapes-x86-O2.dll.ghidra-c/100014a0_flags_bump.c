
uint __cdecl flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
                    /* 0x14a0  12  flags_bump */
  uVar1 = *param_1;
  uVar3 = uVar1 + 0x10 & 0xfff0;
  uVar2 = uVar1 & 0xffff000e;
  if (uVar3 < 0xfa01) {
    uVar2 = uVar1 & 0xffff000f;
  }
  *param_1 = uVar2 | uVar3;
  return uVar3 >> 4;
}

