
u16 __truncxfhf2(compiler_rt_f80__struct_2_Abi a)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  
  uVar3 = a._8_4_;
  uVar8 = a.mantissa._4_4_;
  uVar7 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 abs_result@[???] */
  uVar10 = uVar3 & 0x7fff;
  uVar9 = uVar8 & 0x7fffffff;
  if ((uVar10 - 0x3ff1 & 0xffff) < (uVar10 - 0x400f & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar2 = (ushort)(uVar9 >> 0x10);
    uVar5 = (ushort)(uVar3 << 10) | uVar2 >> 5;
    uVar9 = uVar8 & 0x1fffff ^ 0x100000;
    bVar1 = 0x100000 < (uVar8 & 0x1fffff);
    if (uVar9 == 0) {
      bVar1 = uVar7 != 0;
    }
    if (bVar1) {
      uVar5 = uVar5 + 0x4001;
    }
    else {
      uVar5 = uVar5 + 0x4000;
      if (uVar7 == 0 && uVar9 == 0) {
        uVar5 = uVar5 + (uVar2 >> 5 & 1);
      }
    }
  }
  else if ((uVar10 == 0x7fff) && (uVar7 != 0 || uVar9 != 0)) {
    uVar5 = a.mantissa._6_2_ >> 5 | 0x7e00;
  }
  else {
    uVar5 = 0x7c00;
                    /* Unresolved local var: u16 shift@[???] */
    if ((uVar10 < 0x400f) && (uVar5 = 0, 0x3fb0 < uVar10)) {
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      uVar3 = 0x30 - uVar3;
      uVar6 = uVar7 << (uVar3 & 0x1f);
      uVar4 = uVar9 >> (uVar3 & 0x1f);
      uVar11 = uVar3 & 0x3f ^ 0x1f;
      uVar10 = uVar6;
      uVar9 = uVar9 << (uVar3 & 0x1f) | (uVar7 >> 1) >> (uVar11 & 0x1f);
      if ((uVar3 & 0x20) != 0) {
        uVar10 = 0;
        uVar9 = uVar6;
      }
      uVar6 = uVar4;
      uVar7 = (uVar8 << 1) << (uVar11 & 0x1f) | uVar7 >> (uVar3 & 0x1f);
      if ((uVar3 & 0x20) != 0) {
        uVar6 = 0;
        uVar7 = uVar4;
      }
      uVar2 = (ushort)(uVar6 >> 0x10);
      uVar5 = uVar2 >> 5;
      uVar3 = uVar6 & 0x1fffff ^ 0x100000;
      bVar1 = (uVar6 & 0x1fffff) >> 0x14 == 0;
      if (uVar3 == 0) {
        bVar1 = uVar7 == 0 && (uVar10 == 0 && uVar9 == 0);
      }
      if (bVar1) {
        if ((uVar7 == 0 && (uVar10 == 0 && uVar9 == 0)) && uVar3 == 0) {
          uVar5 = (uVar2 >> 5 & 1) + (uVar2 >> 5);
        }
      }
      else {
        uVar5 = (uVar2 >> 5) + 1;
      }
    }
  }
  return uVar5 | a.exponent & 0x8000;
}

