
f64 __truncxfdf2(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
  uVar8 = a._8_4_;
  uVar5 = a.mantissa._4_4_;
  uVar4 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: u64 abs_result@[???]
                       Unresolved local var: u64 result@[???] */
  uVar1 = uVar8 & 0x7fff;
  uVar3 = uVar5 & 0x7fffffff;
  if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar6 = uVar4 >> 0xb | uVar5 << 0x15;
    uVar2 = uVar8 << 0x14 | uVar3 >> 0xb;
    if ((uVar4 & 0x7ff) < 0x401) {
      uVar2 = uVar2 + 0x40000000;
      if ((uVar4 & 0x7ff) == 0x400) {
        uVar3 = uVar6 + (uVar4 >> 0xb & 1);
        uVar2 = uVar2 + (uVar3 < uVar6);
        uVar6 = uVar3;
      }
    }
    else {
      uVar2 = uVar2 + (uVar6 + 1 == 0) + 0x40000000;
      uVar6 = uVar6 + 1;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar4 != 0 || uVar3 != 0)) {
    uVar2 = uVar5 >> 0xb | 0x7ff80000;
    uVar6 = uVar4 >> 0xb | uVar5 << 0x15;
  }
  else if (uVar1 < 0x43ff) {
                    /* Unresolved local var: u16 shift@[???] */
    uVar6 = 0;
    uVar2 = 0;
    if (0x3bc0 < uVar1) {
      uVar1 = -uVar8;
                    /* Unresolved local var: u64 round_bits@[???]
                       Unresolved local var: u1 sticky@[???] */
      uVar2 = uVar3 >> (uVar1 & 0x1f);
      uVar7 = uVar1 & 0x20;
      uVar10 = uVar4 << (uVar1 & 0x1f);
      uVar9 = uVar1 & 0x3f ^ 0x1f;
      uVar6 = uVar2;
      if (uVar7 != 0) {
        uVar6 = 0;
      }
      uVar5 = (uVar5 << 1) << (uVar9 & 0x1f) | uVar4 >> (uVar1 & 0x1f);
      if (uVar7 != 0) {
        uVar5 = uVar2;
      }
      uVar2 = uVar6 >> 0xb;
      uVar3 = uVar3 << (uVar1 & 0x1f) | (uVar4 >> 1) >> (uVar9 & 0x1f);
      if (uVar7 != 0) {
        uVar3 = uVar10;
      }
      uVar6 = uVar5 >> 0xb | uVar6 << 0x15;
      if (uVar7 != 0) {
        uVar10 = 0;
      }
      uVar3 = uVar5 & 0x7ff | (uint)(uVar10 != 0 || uVar3 != 0);
      if (uVar3 < 0x401) {
        if (uVar3 == 0x400) {
          uVar3 = uVar5 >> 0xb & 1;
          uVar6 = uVar3 + uVar6;
          uVar2 = uVar2 + (uVar6 < uVar3);
        }
      }
      else {
        uVar6 = uVar6 + 1;
        uVar2 = uVar2 + (uVar6 == 0);
      }
    }
  }
  else {
    uVar2 = 0x7ff00000;
    uVar6 = 0;
  }
  return (f64)CONCAT44(uVar2 | (uVar8 & 0x8000) << 0x10,uVar6);
}

