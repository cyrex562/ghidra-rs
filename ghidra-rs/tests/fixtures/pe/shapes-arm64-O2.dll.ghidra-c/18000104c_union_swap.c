
uint union_swap(uint param_1)

{
  uint uVar1;
  
                    /* 0x104c  38  union_swap */
  uVar1 = (param_1 & 0xff00ff00) >> 8 | (param_1 & 0xff00ff) << 8;
  return uVar1 >> 0x10 | uVar1 << 0x10;
}

