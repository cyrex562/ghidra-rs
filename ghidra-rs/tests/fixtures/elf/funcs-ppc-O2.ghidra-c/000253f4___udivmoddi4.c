
u64 __udivmoddi4(u64 a,u64 b,__u64 maybe_rem)

{
  bool bVar1;
  uint uVar2;
  uint uVar4;
  ulonglong uVar3;
  ulonglong in_r4;
  uint uVar5;
  __u64 in__r5;
  ulonglong uVar6;
  ulonglong in_r6;
  uint uVar7;
  int *in__r7;
  ulonglong uVar8;
  int iVar10;
  ulonglong uVar9;
  ulonglong uVar11;
  __u64 puVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  bool bVar16;
  
  uVar8 = ZEXT48(maybe_rem);
  bVar16 = true;
                    /* Unresolved local var: u32[2] a@[???]
                       Unresolved local var: u32[2] q@[???]
                       Unresolved local var: u32[2] b@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u5 sr@[???]
                       Unresolved local var: u32 bn_hi@[???]
                       Unresolved local var: u32 a1@[???]
                       Unresolved local var: u32 a2@[???]
                       Unresolved local var: u32 q_hat@[???]
                       Unresolved local var: u64 prod_lo@[???]
                       Unresolved local var: u32[2] prod_lo_parts@[???]
                       Unresolved local var: u64 prod_hi@[???]
                       Unresolved local var: u32[2] prod_hi_parts@[???]
                       Unresolved local var: struct_{_u32,_u1_} mid_add@[???]
                       Unresolved local var: u32 p_mid@[???]
                       Unresolved local var: u32 p_top@[???]
                       Unresolved local var: u32 p_lo@[???]
                       Unresolved local var: u32[2] r@[???] */
  bVar1 = true;
  uVar5 = (uint)in_r4;
  if (maybe_rem < in__r5) {
    if ((in_r6 & 0xffffffff) <= (in_r4 & 0xffffffff)) {
LAB_0002545c:
      bVar16 = false;
    }
  }
  else {
    bVar1 = false;
    if ((in_r6 & 0xffffffff) <= (in_r4 & 0xffffffff)) goto LAB_0002545c;
  }
  if (maybe_rem == in__r5) {
    bVar1 = bVar16;
  }
  if (bVar1) {
    if (in__r7 != (int *)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg7(r7)] */
      *in__r7 = (int)maybe_rem;
      in__r7[1] = uVar5;
    }
    uVar13 = 0;
    uVar8 = 0;
    goto LAB_000257e8;
  }
  uVar7 = (uint)in_r6;
  if (in__r5 == (__u64)0x0) {
    if (ZEXT48(maybe_rem) < (in_r6 & 0xffffffff)) {
                    /* Unresolved local var: u32 v@[???]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
      iVar10 = (int)LZCOUNT(uVar7);
      if (LZCOUNT(uVar7) != 0) {
        in_r6 = (ulonglong)(uVar7 << iVar10);
        uVar8 = (ulonglong)(uVar5 >> (-iVar10 & 0x1fU) | (int)maybe_rem << iVar10);
        in_r4 = (ulonglong)(uVar5 << iVar10);
      }
      uVar11 = (in_r6 & 0xffffffff) >> 0x10;
      uVar6 = uVar8 / uVar11;
      uVar9 = (in_r4 & 0xffffffff) >> 0x10;
      uVar5 = (uint)in_r6;
      iVar14 = (int)((in_r6 & 0xffffffff) >> 0x10);
      uVar3 = uVar8 - (longlong)(int)uVar6 * (longlong)iVar14;
      do {
        if (((uVar6 & 0xffffffff) < 0x10000) &&
           (((longlong)(int)uVar6 * (longlong)(int)(uVar5 & 0xffff) & 0xffffffffU) <=
            ((uVar3 & 0xffff) << 0x10 | uVar9))) break;
        uVar3 = uVar3 + uVar11;
        uVar6 = uVar6 - 1;
      } while ((uVar3 & 0xffffffff) < 0x10000);
      uVar9 = ((uVar8 & 0xffff) << 0x10 | uVar9) - (longlong)(int)uVar6 * (longlong)(int)uVar5;
      uVar8 = (uVar9 & 0xffffffff) / uVar11;
      uVar3 = uVar9 - (longlong)(int)uVar8 * (longlong)iVar14;
      do {
        if (((uVar8 & 0xffffffff) < 0x10000) &&
           (((longlong)(int)uVar8 * (longlong)(int)(uVar5 & 0xffff) & 0xffffffffU) <=
            ((uVar3 & 0xffff) << 0x10 | in_r4 & 0xffff))) break;
        uVar3 = uVar3 + uVar11;
        uVar8 = uVar8 - 1;
      } while ((uVar3 & 0xffff0000) == 0);
      uVar5 = ((uint)((uVar9 & 0xffffffff) << 0x10) | (uint)(in_r4 & 0xffff)) - (int)uVar8 * uVar5
              >> iVar10;
      uVar13 = 0;
      uVar8 = uVar8 + (uVar6 & 0xffff) * 0x10000;
    }
    else {
      uVar13 = (uint)maybe_rem / uVar7;
                    /* Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
      uVar8 = uVar8 - (longlong)(int)uVar13 * (longlong)(int)uVar7;
      iVar10 = (int)LZCOUNT(uVar7);
      if (LZCOUNT(uVar7) != 0) {
        in_r6 = (ulonglong)(uVar7 << iVar10);
        uVar8 = (ulonglong)((int)uVar8 << iVar10 | uVar5 >> (-iVar10 & 0x1fU));
        in_r4 = (ulonglong)(uVar5 << iVar10);
      }
      uVar11 = (in_r6 & 0xffffffff) >> 0x10;
      uVar6 = (uVar8 & 0xffffffff) / uVar11;
      uVar5 = (uint)in_r6;
      uVar9 = (in_r4 & 0xffffffff) >> 0x10;
      iVar14 = (int)((in_r6 & 0xffffffff) >> 0x10);
      uVar3 = uVar8 - (longlong)(int)uVar6 * (longlong)iVar14;
      do {
        if (((uVar6 & 0xffffffff) < 0x10000) &&
           (((longlong)(int)uVar6 * (longlong)(int)(uVar5 & 0xffff) & 0xffffffffU) <=
            ((uVar3 & 0xffff) << 0x10 | uVar9))) break;
        uVar3 = uVar3 + uVar11;
        uVar6 = uVar6 - 1;
      } while ((uVar3 & 0xffffffff) < 0x10000);
      uVar3 = ((uVar8 & 0xffff) << 0x10 | uVar9) - (longlong)(int)uVar6 * (longlong)(int)uVar5;
      uVar8 = (uVar3 & 0xffffffff) / uVar11;
      uVar9 = uVar3 - (longlong)(int)uVar8 * (longlong)iVar14;
      do {
        if (((uVar8 & 0xffffffff) < 0x10000) &&
           (((longlong)(int)uVar8 * (longlong)(int)(uVar5 & 0xffff) & 0xffffffffU) <=
            ((uVar9 & 0xffff) << 0x10 | in_r4 & 0xffff))) break;
        uVar9 = uVar9 + uVar11;
        uVar8 = uVar8 - 1;
      } while ((uVar9 & 0xffff0000) == 0);
      uVar5 = ((uint)((uVar3 & 0xffffffff) << 0x10) | (uint)(in_r4 & 0xffff)) - (int)uVar8 * uVar5
              >> iVar10;
      uVar8 = uVar8 + (uVar6 & 0xffff) * 0x10000;
    }
    if (in__r7 != (int *)0x0) {
      in__r7[1] = uVar5;
      *in__r7 = 0;
    }
    goto LAB_000257e8;
  }
  if (LZCOUNT(in__r5) == 0) {
    uVar8 = 1;
    if (in__r7 != (int *)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg7(r7)] */
      in__r7[1] = uVar5 - uVar7;
      iVar10 = -((int)in__r5 + (uint)(in_r4 < in_r6));
      goto LAB_000256e4;
    }
  }
  else {
    iVar10 = (int)LZCOUNT(in__r5);
    uVar4 = -iVar10 & 0x1f;
    uVar13 = uVar7 >> uVar4 | (int)in__r5 << iVar10;
                    /* Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
    uVar11 = LZCOUNT(uVar13);
    uVar8 = uVar11 & 0x1f;
    uVar15 = uVar5 >> uVar4 | (int)maybe_rem << iVar10;
    uVar4 = (uint)maybe_rem >> uVar4;
    if (uVar8 != 0) {
      iVar10 = (int)uVar8;
      uVar13 = uVar13 << iVar10;
      uVar4 = uVar4 << iVar10 | uVar15 >> (-(int)uVar11 & 0x1fU);
      uVar15 = uVar15 << iVar10;
    }
    uVar2 = uVar13 >> 0x10;
    uVar11 = (ulonglong)uVar2;
    uVar9 = uVar4 / uVar11;
    uVar8 = (ulonglong)uVar4 - (longlong)(int)uVar9 * (longlong)(int)uVar2;
    do {
      if (((uVar9 & 0xffffffff) < 0x10000) &&
         (((longlong)(int)uVar9 * (longlong)(int)(uVar13 & 0xffff) & 0xffffffffU) <=
          ((uVar8 & 0xffff) << 0x10 | (ulonglong)(uVar15 >> 0x10)))) break;
      uVar8 = uVar8 + uVar11;
      uVar9 = uVar9 - 1;
    } while ((uVar8 & 0xffffffff) < 0x10000);
    uVar3 = (((ulonglong)uVar4 & 0xffff) << 0x10 | (ulonglong)(uVar15 >> 0x10)) -
            (longlong)(int)uVar9 * (longlong)(int)uVar13;
    uVar8 = (uVar3 & 0xffffffff) / uVar11;
    uVar3 = uVar3 - (longlong)(int)uVar8 * (longlong)(int)uVar2;
    do {
      if (((uVar8 & 0xffffffff) < 0x10000) &&
         (((longlong)(int)uVar8 * (longlong)(int)(uVar13 & 0xffff) & 0xffffffffU) <=
          ((uVar3 & 0xffff) << 0x10 | (ulonglong)uVar15 & 0xffff))) break;
      uVar3 = uVar3 + uVar11;
      uVar8 = uVar8 - 1;
    } while ((uVar3 & 0xffff0000) == 0);
    uVar8 = uVar8 + (uVar9 & 0xffff) * 0x10000;
    uVar11 = (in_r6 & 0xffffffff) * (uVar8 & 0xffffffff);
    uVar3 = (longlong)(int)in__r5 * (longlong)(int)uVar8;
    puVar12 = (__u64)((int)uVar3 + (int)(uVar11 >> 0x20));
    uVar9 = (longlong)(int)uVar7 * (longlong)(int)uVar8;
    if (((ZEXT48(in__r5) * (uVar8 & 0xffffffff) >> 0x20 !=
          (-(ulonglong)CARRY8(uVar3,uVar11 >> 0x20) & 0xffffffff)) || (maybe_rem < puVar12)) ||
       ((puVar12 == maybe_rem && ((in_r4 & 0xffffffff) < (uVar9 & 0xffffffff))))) {
                    /* Unresolved local var: struct_{_u32,_u1_} sub_lo@[???]
                       Unresolved local var: struct_{_u32,_u1_} sub_mid2@[???] */
      bVar16 = in_r6 <= uVar9;
      uVar9 = uVar9 - in_r6;
      uVar8 = uVar8 - 1;
      puVar12 = (__u64)((int)puVar12 - ((bVar16 ^ 1) + (int)in__r5));
    }
    if (in__r7 != (int *)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg7(r7)]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_lo@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi2@[???] */
      iVar10 = -(uVar9 <= in_r4 ^ 1) - (int)puVar12;
      in__r7[1] = uVar5 - (int)uVar9;
LAB_000256e4:
      *in__r7 = (int)maybe_rem + iVar10;
    }
  }
  uVar13 = 0;
LAB_000257e8:
  return CONCAT44(uVar13,(int)uVar8);
}

