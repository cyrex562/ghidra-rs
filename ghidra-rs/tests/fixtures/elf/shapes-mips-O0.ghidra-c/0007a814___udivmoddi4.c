
u64 __udivmoddi4(u64 a,u64 b,__u64 maybe_rem)

{
  longlong lVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  
  uVar4 = (uint)(b >> 0x20);
  uVar8 = (uint)b;
  uVar12 = (uint)(a >> 0x20);
  uVar7 = (uint)a;
                    /* Unresolved local var: u32[2] a@[???]
                       Unresolved local var: u32[2] b@[???]
                       Unresolved local var: u32[2] q@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 a2@[???]
                       Unresolved local var: u32 a1@[???]
                       Unresolved local var: u5 sr@[???]
                       Unresolved local var: u32 bn_hi@[???]
                       Unresolved local var: u32 q_hat@[???]
                       Unresolved local var: u64 prod_lo@[???]
                       Unresolved local var: u32[2] prod_lo_parts@[???]
                       Unresolved local var: struct_{_u32,_u1_} mid_add@[???]
                       Unresolved local var: u32 p_mid@[???]
                       Unresolved local var: u32 p_lo@[???]
                       Unresolved local var: u64 prod_hi@[???]
                       Unresolved local var: u32[2] prod_hi_parts@[???]
                       Unresolved local var: u32 p_top@[???]
                       Unresolved local var: u32[2] r@[???] */
  bVar2 = uVar12 < uVar4;
  if (uVar12 == uVar4) {
    bVar2 = uVar7 < uVar8;
  }
  if (bVar2) {
    if (maybe_rem == (__u64)0x0) {
      uVar3 = 0;
      uVar4 = 0;
    }
    else {
      uVar3 = 0;
      uVar4 = 0;
      *maybe_rem = a;
                    /* Unresolved local var: u64 * rem@[DW_OP_reg8(t0)] */
    }
  }
  else if (uVar4 == 0) {
    if (uVar12 < uVar8) {
                    /* Unresolved local var: u32 v@[DW_OP_reg6(a2)]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
      uVar4 = LZCOUNT(uVar8);
      if (uVar4 != 0) {
        uVar8 = uVar8 << (uVar4 & 0x1f);
        a = CONCAT44(uVar7 >> (-uVar4 & 0x1f) | uVar12 << (uVar4 & 0x1f),uVar7 << (uVar4 & 0x1f));
      }
      uVar3 = (uint)(a >> 0x20);
      uVar5 = uVar8 >> 0x10;
      uVar11 = (uint)a & 0xffff;
      uVar7 = (uint)a >> 0x10;
      uVar12 = uVar3 / uVar5;
      uVar9 = uVar3 % uVar5;
      if (uVar5 == 0) {
        trap(7);
      }
      do {
        if ((uVar12 >> 0x10 == 0) && (uVar12 * (uVar8 & 0xffff) <= (uVar9 << 0x10 | uVar7))) break;
        uVar9 = uVar9 + uVar5;
        uVar12 = uVar12 - 1;
      } while (uVar9 >> 0x10 == 0);
      uVar7 = (uVar3 << 0x10 | uVar7) - uVar12 * uVar8;
      uVar3 = uVar7 / uVar5;
      uVar9 = uVar7 % uVar5;
      if (uVar5 == 0) {
        trap(7);
      }
      do {
        if ((uVar3 >> 0x10 == 0) && (uVar3 * (uVar8 & 0xffff) <= (uVar9 << 0x10 | uVar11))) break;
        uVar9 = uVar9 + uVar5;
        uVar3 = uVar3 - 1;
      } while (uVar9 >> 0x10 == 0);
      uVar7 = (uVar7 * 0x10000 | uVar11) - uVar3 * uVar8 >> (uVar4 & 0x1f);
      uVar4 = 0;
      uVar3 = uVar3 + uVar12 * 0x10000;
    }
    else {
      uVar4 = uVar12 / uVar8;
      uVar12 = uVar12 % uVar8;
                    /* Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
      uVar11 = LZCOUNT(uVar8);
      if (uVar8 == 0) {
        trap(7);
      }
      if (uVar11 != 0) {
        uVar8 = uVar8 << (uVar11 & 0x1f);
        uVar3 = uVar7 >> (-uVar11 & 0x1f);
        uVar7 = uVar7 << (uVar11 & 0x1f);
        uVar12 = uVar12 << (uVar11 & 0x1f) | uVar3;
      }
      uVar9 = uVar8 >> 0x10;
      uVar5 = uVar12 / uVar9;
      uVar3 = uVar12 % uVar9;
      if (uVar9 == 0) {
        trap(7);
      }
      do {
        if ((uVar5 >> 0x10 == 0) && (uVar5 * (uVar8 & 0xffff) <= (uVar3 << 0x10 | uVar7 >> 0x10)))
        break;
        uVar3 = uVar3 + uVar9;
        uVar5 = uVar5 - 1;
      } while (uVar3 >> 0x10 == 0);
      uVar12 = (uVar12 << 0x10 | uVar7 >> 0x10) - uVar5 * uVar8;
      uVar3 = uVar12 / uVar9;
      uVar10 = uVar12 % uVar9;
      if (uVar9 == 0) {
        trap(7);
      }
      do {
        if ((uVar3 >> 0x10 == 0) && (uVar3 * (uVar8 & 0xffff) <= (uVar10 << 0x10 | uVar7 & 0xffff)))
        break;
        uVar10 = uVar10 + uVar9;
        uVar3 = uVar3 - 1;
      } while (uVar10 >> 0x10 == 0);
      uVar7 = (uVar12 * 0x10000 | uVar7 & 0xffff) - uVar3 * uVar8 >> (uVar11 & 0x1f);
      uVar3 = uVar3 + uVar5 * 0x10000;
    }
    if (maybe_rem != (__u64)0x0) {
      *(uint *)maybe_rem = uVar7;
      *(undefined4 *)((int)maybe_rem + 4) = 0;
    }
  }
  else {
    uVar3 = LZCOUNT(uVar4);
    if (uVar3 == 0) {
      uVar4 = 0;
      uVar3 = 1;
      if (maybe_rem != (__u64)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg8(t0)] */
        *maybe_rem = a - b;
      }
    }
    else {
      uVar11 = -uVar3;
      uVar9 = uVar7 >> (uVar11 & 0x1f) | uVar12 << (uVar3 & 0x1f);
      uVar10 = uVar8 >> (uVar11 & 0x1f) | uVar4 << (uVar3 & 0x1f);
                    /* Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
      uVar5 = LZCOUNT(uVar10);
      uVar3 = uVar5 & 0x1f;
      uVar11 = uVar12 >> (uVar11 & 0x1f);
      if (uVar3 != 0) {
        uVar10 = uVar10 << uVar3;
        uVar5 = uVar9 >> (-uVar5 & 0x1f);
        uVar9 = uVar9 << uVar3;
        uVar11 = uVar11 << uVar3 | uVar5;
      }
      uVar6 = uVar10 >> 0x10;
      uVar5 = uVar11 / uVar6;
      uVar3 = uVar11 % uVar6;
      if (uVar6 == 0) {
        trap(7);
      }
      do {
        if ((uVar5 >> 0x10 == 0) && (uVar5 * (uVar10 & 0xffff) <= (uVar3 << 0x10 | uVar9 >> 0x10)))
        break;
        uVar3 = uVar3 + uVar6;
        uVar5 = uVar5 - 1;
      } while (uVar3 >> 0x10 == 0);
      uVar11 = (uVar11 << 0x10 | uVar9 >> 0x10) - uVar5 * uVar10;
      uVar3 = uVar11 / uVar6;
      uVar11 = uVar11 % uVar6;
      if (uVar6 == 0) {
        trap(7);
      }
      do {
        if ((uVar3 >> 0x10 == 0) && (uVar3 * (uVar10 & 0xffff) <= (uVar11 << 0x10 | uVar9 & 0xffff))
           ) break;
        uVar11 = uVar11 + uVar6;
        uVar3 = uVar3 - 1;
      } while (uVar11 >> 0x10 == 0);
      uVar3 = uVar3 + uVar5 * 0x10000;
      lVar1 = (b & 0xffffffff) * (ulonglong)uVar3;
      uVar11 = (uint)lVar1;
      uVar5 = (uint)((ulonglong)uVar4 * (ulonglong)uVar3);
      uVar9 = uVar5 + (int)((ulonglong)lVar1 >> 0x20);
      if ((((int)((ulonglong)uVar4 * (ulonglong)uVar3 >> 0x20) != -(uint)(uVar9 < uVar5)) ||
          (uVar12 < uVar9)) || ((uVar9 == uVar12 && (uVar7 < uVar11)))) {
                    /* Unresolved local var: struct_{_u32,_u1_} sub_mid2@[???]
                       Unresolved local var: struct_{_u32,_u1_} sub_lo@[???] */
        uVar3 = uVar3 - 1;
        uVar9 = uVar9 - ((uVar11 < uVar11 - uVar8) + uVar4);
        uVar11 = uVar11 - uVar8;
      }
      if (maybe_rem == (__u64)0x0) {
        uVar4 = 0;
      }
      else {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg8(t0)]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi2@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_lo@[???] */
        *(uint *)maybe_rem = uVar7 - uVar11;
        uVar4 = 0;
        *(uint *)((int)maybe_rem + 4) = (uVar12 - uVar9) - (uint)(uVar7 < uVar7 - uVar11);
      }
    }
  }
  return CONCAT44(uVar4,uVar3);
}

