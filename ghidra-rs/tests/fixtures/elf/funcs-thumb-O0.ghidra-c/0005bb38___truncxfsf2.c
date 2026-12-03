
f32 __truncxfsf2(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  
  uVar3 = a._8_4_;
  uVar2 = a.mantissa._4_4_;
  uVar7 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 abs_result@[???]
                       Unresolved local var: u32 result@[???] */
  uVar5 = uVar3 & 0x7fff;
  uVar8 = uVar2 & 0x7fffffff;
  if ((uVar5 - 0x3f81 & 0xffff) < (uVar5 - 0x407f & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar2 = uVar2 & 0xff;
    uVar4 = uVar3 << 0x17 | uVar8 >> 8;
    if (uVar2 < 0x80 || 0x80 - uVar2 < (uint)(uVar7 == 0)) {
      uVar4 = uVar4 + 0x40000000;
      if (uVar7 == 0 && uVar2 == 0x80) {
        uVar4 = uVar4 + (uVar8 >> 8 & 1);
      }
      return (f32)(uVar4 | (uVar3 & 0x8000) << 0x10);
    }
    uVar4 = uVar4 + 0x40000001;
  }
  else {
    uVar4 = 0x7f800000;
    if ((uVar5 == 0x7fff) && (uVar7 != 0 || uVar8 != 0)) {
      return (f32)(uVar2 >> 8 | 0x7fc00000 | (uVar3 & 0x8000) << 0x10);
    }
                    /* Unresolved local var: u16 shift@[???] */
    if ((uVar5 < 0x407f) && (uVar4 = 0, 0x3f40 < uVar5)) {
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      uVar2 = -uVar3 & 0x3f;
      uVar5 = uVar2 - 0x20;
      bVar9 = -1 < (int)uVar5;
      iVar6 = uVar7 << uVar2;
      if (bVar9) {
        iVar6 = 0;
      }
      uVar4 = uVar7 >> (0x20 - uVar2 & 0xff) | uVar8 << uVar2;
      if (bVar9) {
        uVar4 = uVar7 << (uVar5 & 0xff);
      }
      uVar1 = uVar7 >> uVar2 | uVar8 << (0x20 - uVar2 & 0xff);
      uVar7 = uVar8 >> uVar2;
      if (bVar9) {
        uVar1 = uVar8 >> (uVar5 & 0xff);
        uVar7 = 0;
      }
      uVar2 = uVar7 >> 8;
      uVar7 = uVar7 & 0xff;
      if (0x80 < uVar7 || uVar7 - 0x80 < (uint)(uVar1 != 0 || (iVar6 != 0 || uVar4 != 0))) {
        return (f32)(uVar2 + 1 | (uVar3 & 0x8000) << 0x10);
      }
      if ((uVar1 == 0 && (iVar6 == 0 && uVar4 == 0)) && uVar7 == 0x80) {
        uVar2 = (uVar2 & 1) + uVar2;
      }
      return (f32)(uVar2 | (uVar3 & 0x8000) << 0x10);
    }
  }
  return (f32)(uVar4 | (uVar3 & 0x8000) << 0x10);
}

