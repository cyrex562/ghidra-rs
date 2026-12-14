
i64 __fixxfdi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  u16 uVar4;
  uint uVar5;
  uint uVar6;
  uint local_28 [8];
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  uVar2 = a._8_4_ & 0x7fff;
  if (uVar2 < 0x3fff) {
    uVar2 = 0;
    uVar3 = 0;
  }
  else {
    uVar4 = a.exponent;
    if (uVar2 < 0x403e) {
      local_28[0] = (uint)a.mantissa;
      local_28[1] = a.mantissa._4_4_;
      local_28[7] = 0;
      local_28[6] = 0;
      local_28[5] = 0;
      local_28[4] = 0;
      local_28[3] = 0;
      local_28[2] = 0;
      uVar2 = 0x3e - (int)(short)uVar4;
      uVar1 = uVar2 >> 3 & 0xc;
      uVar5 = *(uint *)((int)local_28 + uVar1 + 4);
      uVar3 = uVar2 & 0x1f ^ 0x1f;
      uVar6 = *(uint *)((int)local_28 + uVar1) >> (uVar2 & 0x1f) | (uVar5 << 1) << uVar3;
      uVar1 = uVar5 >> (uVar2 & 0x1f) | (*(int *)((int)local_28 + uVar1 + 8) << 1) << uVar3;
      uVar2 = -uVar6;
      if (-1 < (short)uVar4) {
        uVar2 = uVar6;
      }
      uVar3 = -(uVar1 + (uVar6 != 0));
      if (-1 < (short)uVar4) {
        uVar3 = uVar1;
      }
    }
    else {
      uVar1 = (int)(short)uVar4 >> 0xf;
      uVar2 = ~uVar1;
      uVar3 = uVar1 ^ 0x7fffffff;
    }
  }
  return CONCAT44(uVar3,uVar2);
}

