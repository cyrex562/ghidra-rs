
f32 __truncxfsf2(compiler_rt_f80__struct_2_Abi *a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  uint uVar5;
  bool bVar6;
  ulonglong uVar7;
  bool bVar8;
  bool bVar9;
  bool bVar10;
  bool bVar11;
  longlong in_r4;
  uint uVar12;
  uint uVar13;
  ulonglong in_r5;
  uint uVar14;
  uint uVar15;
  
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 abs_result@[???]
                       Unresolved local var: u32 result@[???] */
  uVar7 = in_r5 & 0x7fff;
  uVar14 = (uint)a & 0x7fffffff;
  if ((uVar7 - 0x407f & 0xffff) <= (uVar7 - 0x3f81 & 0xffff)) {
    if ((uVar7 == 0x7fff) && (in_r4 != 0 || ((uint)a & 0x7fffffff) != 0)) {
      uVar15 = (uint)a >> 8 | 0x7fc00000;
      goto LAB_00080410;
    }
    uVar15 = 0x7f800000;
                    /* Unresolved local var: u16 shift@[???] */
    if ((0x407e < uVar7) || (uVar15 = 0, uVar7 < 0x3f41)) goto LAB_00080410;
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u64 round_bits@[???]
                       Unresolved local var: u1 sticky@[???] */
    uVar5 = -(int)in_r5 & 0x3f;
    uVar12 = (uint)in_r4;
    iVar1 = uVar14 << (0x20 - uVar5 & 0x3f);
    uVar2 = uVar14 >> uVar5;
    uVar3 = uVar14 >> (uVar5 - 0x20 & 0x3f);
    uVar13 = uVar2 & 0xff;
    bVar8 = uVar12 << uVar5 == 0;
    bVar10 = uVar14 << uVar5 == 0;
    bVar11 = uVar12 >> (0x20 - uVar5 & 0x3f) == 0;
    bVar9 = uVar12 << (uVar5 - 0x20 & 0x3f) == 0;
    bVar6 = true;
    if (uVar13 < 0x81) {
      if (uVar13 != 0x80) goto LAB_000803c0;
LAB_0008043c:
      if (((uVar12 >> uVar5 == 0 && iVar1 == 0) && uVar3 == 0) &&
          (bVar8 && ((bVar10 && bVar11) && bVar9))) goto LAB_00080450;
    }
    else {
      bVar6 = false;
      if (uVar13 == 0x80) goto LAB_0008043c;
LAB_000803c0:
      if (bVar6) {
LAB_00080450:
        uVar15 = uVar2 >> 8;
        if ((((uVar12 >> uVar5 == 0 && iVar1 == 0) && uVar3 == 0) &&
            (bVar8 && ((bVar10 && bVar11) && bVar9))) && uVar13 == 0x80) {
          uVar15 = (uVar2 >> 8 & 1) + uVar15;
        }
        goto LAB_00080410;
      }
    }
    uVar15 = (uVar2 >> 8) + 1;
    goto LAB_00080410;
  }
                    /* Unresolved local var: u64 round_bits@[???] */
  uVar14 = (uint)a & 0xff;
  bVar6 = true;
  if (uVar14 < 0x81) {
    bVar6 = false;
    uVar15 = (uint)a >> 8 & 0x7fffff;
    lVar4 = -(ulonglong)(in_r4 == 0) - (in_r4 + -1);
    if (uVar14 != 0x80) goto LAB_000803e8;
LAB_00080310:
    uVar15 = (uint)((in_r5 & 0x1ff) << 0x17) | uVar15;
    if ((in_r4 + lVar4 & 0xffffffffU) == 0) {
LAB_000803f8:
      uVar15 = uVar15 + 0x40000000;
      if (in_r4 == 0 && uVar14 == 0x80) {
        uVar15 = uVar15 + ((uint)a >> 8 & 1);
      }
      goto LAB_00080410;
    }
  }
  else {
    uVar15 = (uint)a >> 8 & 0x7fffff;
    lVar4 = (1 - in_r4) - (ulonglong)(in_r4 == 0);
    if (uVar14 == 0x80) goto LAB_00080310;
LAB_000803e8:
    uVar15 = (uint)((in_r5 & 0x1ff) << 0x17) | uVar15;
    if (!bVar6) goto LAB_000803f8;
  }
  uVar15 = uVar15 + 0x40000001;
LAB_00080410:
  return (f32)(uVar15 | (uint)((in_r5 & 0xffffffff) << 0x10) & 0x80000000);
}

