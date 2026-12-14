
u64 __fixunsxfdi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_28 [8];
  
  uVar1 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 result@[???] */
  if ((short)a.exponent < 0) {
    uVar2 = 0;
  }
  else {
    uVar5 = a._8_4_ & 0x7fff;
    uVar2 = 0;
    if (0x3ffe < uVar5) {
      uVar1 = 0xffffffff;
      uVar2 = 0xffffffff;
      if (uVar5 - 0x3fff < 0x40) {
        if (uVar5 - 0x3fff == 0x3f) {
          uVar1 = (uint)a.mantissa;
          uVar2 = a.mantissa._4_4_;
        }
        else {
          local_28[0] = (uint)a.mantissa;
          local_28[1] = a.mantissa._4_4_;
          local_28[7] = 0;
          local_28[6] = 0;
          local_28[5] = 0;
          local_28[4] = 0;
          local_28[3] = 0;
          local_28[2] = 0;
          uVar5 = 0x3e - uVar5;
          uVar1 = uVar5 >> 3 & 0xc;
          uVar4 = uVar5 & 0x1f ^ 0x1f;
          uVar3 = *(uint *)((int)local_28 + uVar1 + 4);
          uVar2 = uVar3 >> (uVar5 & 0x1f) | (*(int *)((int)local_28 + uVar1 + 8) << 1) << uVar4;
          uVar1 = *(uint *)((int)local_28 + uVar1) >> (uVar5 & 0x1f) | (uVar3 << 1) << uVar4;
        }
      }
    }
  }
  return CONCAT44(uVar2,uVar1);
}

