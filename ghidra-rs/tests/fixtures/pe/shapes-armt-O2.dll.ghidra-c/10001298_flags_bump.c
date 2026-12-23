
uint flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  
                    /* 0x1299  12  flags_bump */
  uVar1 = *param_1 + 0x10 & 0xfff0;
  uVar2 = uVar1 + (*param_1 & 0xffff000f);
  if (64000 < uVar1) {
    uVar2 = uVar2 & 0xfffffffe;
  }
  *param_1 = uVar2;
  return (uVar2 & 0xffff) >> 4;
}

