
f16 __truncxfhf2(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  bool bVar9;
  
  uVar4 = a._8_4_;
  uVar2 = a.mantissa._4_4_;
  uVar3 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 abs_result@[???] */
  uVar6 = uVar4 & 0x7fff;
  uVar8 = uVar2 & 0x7fffffff;
  if ((uVar6 - 0x3ff1 & 0xffff) < (uVar6 - 0x400f & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar2 = uVar2 & 0x1fffff;
    uVar5 = uVar4 << 10 | uVar8 >> 0x15;
    if (uVar2 < 0x100000 || 0x100000 - uVar2 < (uint)(uVar3 == 0)) {
      uVar5 = uVar5 + 0x4000;
      if (uVar3 == 0 && uVar2 == 0x100000) {
        uVar5 = uVar5 + (uVar8 >> 0x15 & 1);
      }
      return (f16)(float)(uVar5 | uVar4 & 0xffff8000);
    }
    uVar5 = uVar5 + 0x4001;
  }
  else {
    if ((uVar6 == 0x7fff) && (uVar3 != 0 || uVar8 != 0)) {
      return (f16)(float)(uVar2 >> 0x15 | 0x7e00 | uVar4 & 0xffff8000);
    }
    uVar5 = 0x7c00;
                    /* Unresolved local var: u16 shift@[???] */
    if ((uVar6 < 0x400f) && (uVar5 = 0, 0x3fb0 < uVar6)) {
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      uVar2 = 0x30 - uVar4 & 0x3f;
      uVar6 = uVar2 - 0x20;
      bVar9 = -1 < (int)uVar6;
      iVar7 = uVar3 << uVar2;
      if (bVar9) {
        iVar7 = 0;
      }
      uVar5 = uVar3 >> (0x20 - uVar2 & 0xff) | uVar8 << uVar2;
      if (bVar9) {
        uVar5 = uVar3 << (uVar6 & 0xff);
      }
      uVar1 = uVar3 >> uVar2 | uVar8 << (0x20 - uVar2 & 0xff);
      uVar3 = uVar8 >> uVar2;
      if (bVar9) {
        uVar1 = uVar8 >> (uVar6 & 0xff);
        uVar3 = 0;
      }
      uVar2 = uVar3 >> 0x15;
      uVar3 = uVar3 & 0x1fffff;
      if (0x100000 < uVar3 || uVar3 - 0x100000 < (uint)(uVar1 != 0 || (iVar7 != 0 || uVar5 != 0))) {
        return (f16)(float)(uVar2 + 1 | uVar4 & 0xffff8000);
      }
      if ((uVar1 == 0 && (iVar7 == 0 && uVar5 == 0)) && uVar3 == 0x100000) {
        uVar2 = (uVar2 & 1) + uVar2;
      }
      return (f16)(float)(uVar2 | uVar4 & 0xffff8000);
    }
  }
  return (f16)(float)(uVar5 | uVar4 & 0xffff8000);
}

