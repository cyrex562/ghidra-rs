
u16 __truncxfhf2(compiler_rt_f80__struct_2_Abi *a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  ushort uVar10;
  longlong in_r4;
  uint uVar11;
  ulonglong in_r5;
  uint uVar12;
  uint uVar13;
  ushort uVar14;
  
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 abs_result@[???] */
  uVar5 = in_r5 & 0x7fff;
  uVar12 = (uint)a & 0x7fffffff;
  uVar10 = (ushort)((uint)a >> 0x10);
  if ((uVar5 - 0x3ff1 & 0xffff) < (uVar5 - 0x400f & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar12 = (uint)a & 0x1fffff;
    bVar4 = in_r4 != 0;
    if (uVar12 != 0x100000) {
      bVar4 = 0x100000 < uVar12;
    }
    uVar14 = (ushort)((in_r5 & 0x3fffff) << 10) | (ushort)((ZEXT48(a) & 0x7fffffff) >> 0x15);
    if (bVar4) {
      uVar14 = uVar14 + 0x4001;
    }
    else {
      uVar14 = uVar14 + 0x4000;
      if (in_r4 == 0 && uVar12 == 0x100000) {
        uVar14 = uVar14 + (uVar10 >> 5 & 1);
      }
    }
    goto LAB_0007f790;
  }
  if ((uVar5 == 0x7fff) && (in_r4 != 0 || ((uint)a & 0x7fffffff) != 0)) {
    uVar14 = uVar10 >> 5 | 0x7e00;
    goto LAB_0007f790;
  }
  uVar14 = 0x7c00;
                    /* Unresolved local var: u16 shift@[???] */
  if ((0x400e < uVar5) || (uVar14 = 0, uVar5 < 0x3fb1)) goto LAB_0007f790;
                    /* Unresolved local var: u64 denormalized_significand@[???]
                       Unresolved local var: u64 round_bits@[???]
                       Unresolved local var: u1 sticky@[???] */
  uVar3 = 0x30U - (int)in_r5 & 0x3f;
  uVar11 = (uint)in_r4;
  iVar1 = uVar12 << (0x20 - uVar3 & 0x3f);
  uVar2 = uVar12 >> (uVar3 - 0x20 & 0x3f);
  uVar13 = uVar12 >> uVar3 & 0x1fffff;
  bVar6 = uVar11 << uVar3 == 0;
  bVar8 = uVar12 << uVar3 == 0;
  bVar9 = uVar11 >> (0x20 - uVar3 & 0x3f) == 0;
  bVar7 = uVar11 << (uVar3 - 0x20 & 0x3f) == 0;
  bVar4 = true;
  uVar10 = (ushort)((uVar12 >> uVar3) >> 0x10);
  if (uVar13 < 0x100001) {
    if (uVar13 != 0x100000) goto LAB_0007f764;
LAB_0007f7bc:
    if (((uVar11 >> uVar3 == 0 && iVar1 == 0) && uVar2 == 0) &&
        (bVar6 && ((bVar8 && bVar9) && bVar7))) goto LAB_0007f7d0;
  }
  else {
    bVar4 = false;
    if (uVar13 == 0x100000) goto LAB_0007f7bc;
LAB_0007f764:
    if (bVar4) {
LAB_0007f7d0:
      uVar14 = uVar10 >> 5;
      if ((((uVar11 >> uVar3 == 0 && iVar1 == 0) && uVar2 == 0) &&
          (bVar6 && ((bVar8 && bVar9) && bVar7))) && uVar13 == 0x100000) {
        uVar14 = (uVar10 >> 5 & 1) + uVar14;
      }
      goto LAB_0007f790;
    }
  }
  uVar14 = (uVar10 >> 5) + 1;
LAB_0007f790:
  return uVar14 | (ushort)in_r5 & 0x8000;
}

