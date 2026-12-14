
f32 __truncxfsf2(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
  uVar8 = a._8_4_;
  uVar7 = a.mantissa._4_4_;
  uVar6 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 abs_result@[???]
                       Unresolved local var: u32 result@[???] */
  uVar9 = uVar8 & 0x7fff;
  uVar1 = uVar7 & 0x7fffffff;
  if ((uVar9 - 0x3f81 & 0xffff) < (uVar9 - 0x407f & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar3 = uVar8 << 0x17 | uVar1 >> 8;
    uVar9 = uVar7 & 0xff ^ 0x80;
    bVar2 = 0x80 < (uVar7 & 0xff);
    if (uVar9 == 0) {
      bVar2 = uVar6 != 0;
    }
    if (bVar2) {
      uVar3 = uVar3 + 0x40000001;
    }
    else {
      uVar3 = uVar3 + 0x40000000;
      if (uVar6 == 0 && uVar9 == 0) {
        uVar3 = uVar3 + (uVar1 >> 8 & 1);
      }
    }
  }
  else if ((uVar9 == 0x7fff) && (uVar6 != 0 || uVar1 != 0)) {
    uVar3 = uVar7 >> 8 | 0x7fc00000;
  }
  else {
    uVar3 = 0x7f800000;
                    /* Unresolved local var: u16 shift@[???] */
    if ((uVar9 < 0x407f) && (uVar3 = 0, 0x3f40 < uVar9)) {
      uVar9 = -uVar8;
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      uVar4 = uVar6 << (uVar9 & 0x1f);
      uVar3 = uVar1 >> (uVar9 & 0x1f);
      uVar10 = uVar9 & 0x3f ^ 0x1f;
      uVar5 = uVar4;
      uVar1 = uVar1 << (uVar9 & 0x1f) | (uVar6 >> 1) >> (uVar10 & 0x1f);
      if ((uVar9 & 0x20) != 0) {
        uVar5 = 0;
        uVar1 = uVar4;
      }
      uVar4 = uVar3;
      uVar6 = (uVar7 << 1) << (uVar10 & 0x1f) | uVar6 >> (uVar9 & 0x1f);
      if ((uVar9 & 0x20) != 0) {
        uVar4 = 0;
        uVar6 = uVar3;
      }
      uVar3 = uVar4 >> 8;
      uVar7 = uVar4 & 0xff ^ 0x80;
      bVar2 = (uVar4 & 0xff) < 0x80;
      if (uVar7 == 0) {
        bVar2 = uVar6 == 0 && (uVar5 == 0 && uVar1 == 0);
      }
      if (bVar2) {
        if ((uVar6 == 0 && (uVar5 == 0 && uVar1 == 0)) && uVar7 == 0) {
          uVar3 = (uVar3 & 1) + uVar3;
        }
      }
      else {
        uVar3 = uVar3 + 1;
      }
    }
  }
  return (f32)(uVar3 | (uVar8 & 0x8000) << 0x10);
}

