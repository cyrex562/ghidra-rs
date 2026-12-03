
/* WARNING: Removing unreachable block (ram,0x0002930c) */

u64 __udivmoddi4(u64 a,u64 b,__u64 maybe_rem)

{
  ulonglong uVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  u32 uVar5;
  u32 uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  u32 uVar14;
  uint uVar15;
  bool bVar16;
  
  uVar9 = (uint)(b >> 0x20);
  uVar11 = (uint)b;
  uVar10 = (uint)(a >> 0x20);
  uVar3 = (uint)a;
                    /* Unresolved local var: u32[2] a@[???]
                       Unresolved local var: u32[2] b@[???]
                       Unresolved local var: u32[2] q@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u5 sr@[???]
                       Unresolved local var: u32 a2@[???]
                       Unresolved local var: u32 bn_hi@[???]
                       Unresolved local var: u32 a1@[???]
                       Unresolved local var: u32 q_hat@[???]
                       Unresolved local var: u32[2] prod_lo_parts@[???]
                       Unresolved local var: u32[2] prod_hi_parts@[???]
                       Unresolved local var: u64 prod_hi@[???]
                       Unresolved local var: u64 prod_lo@[???]
                       Unresolved local var: struct_{_u32,_u1_} mid_add@[???]
                       Unresolved local var: u32 p_mid@[???]
                       Unresolved local var: u32 p_top@[???]
                       Unresolved local var: u32 p_lo@[???]
                       Unresolved local var: u32[2] r@[???] */
  if (uVar9 < uVar10 || uVar10 - uVar9 < (uint)(uVar11 <= uVar3)) {
    if (uVar9 == 0) {
      if (uVar10 < uVar11) {
                    /* Unresolved local var: u32 v@[DW_OP_reg10(r10)]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
        iVar12 = LZCOUNT(uVar11);
        if (iVar12 != 0) {
          uVar11 = uVar11 << iVar12;
          a = CONCAT44(uVar3 >> (-iVar12 & 0x1fU) | uVar10 << iVar12,uVar3 << iVar12);
        }
        uVar6 = (u32)(a >> 0x20);
        uVar3 = uVar11 >> 0x10;
        uVar14 = __aeabi_uidiv(uVar6,uVar3);
        uVar9 = uVar6 - uVar14 * uVar3;
        uVar15 = (uint)a & 0xffff;
        uVar10 = (uint)a >> 0x10;
        do {
          if ((uVar14 >> 0x10 == 0) && (uVar14 * (uVar11 & 0xffff) <= (uVar10 | uVar9 << 0x10)))
          break;
          uVar9 = uVar9 + uVar3;
          uVar14 = uVar14 - 1;
        } while (uVar9 >> 0x10 == 0);
        uVar6 = (uVar10 | uVar6 << 0x10) - uVar14 * uVar11;
        uVar4 = __aeabi_uidiv(uVar6,uVar3);
        uVar10 = uVar6 - uVar4 * uVar3;
        do {
          if ((uVar4 >> 0x10 == 0) && (uVar4 * (uVar11 & 0xffff) <= (uVar15 | uVar10 << 0x10)))
          break;
          uVar10 = uVar10 + uVar3;
          uVar4 = uVar4 - 1;
        } while (uVar10 < 0x10000);
        uVar11 = (uVar15 | uVar6 * 0x10000) - uVar4 * uVar11 >> iVar12;
        uVar6 = 0;
        uVar4 = uVar4 + uVar14 * 0x10000;
      }
      else {
        uVar6 = __aeabi_uidiv(uVar10,uVar11);
        uVar14 = uVar10 - uVar6 * uVar11;
                    /* Unresolved local var: u32 v@[???]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
        iVar12 = LZCOUNT(uVar11);
        if (iVar12 != 0) {
          uVar11 = uVar11 << iVar12;
          uVar14 = uVar14 << iVar12 | uVar3 >> (-iVar12 & 0x1fU);
          uVar3 = uVar3 << iVar12;
        }
        uVar10 = uVar11 >> 0x10;
        uVar5 = __aeabi_uidiv(uVar14,uVar10);
        uVar9 = uVar14 - uVar5 * uVar10;
        do {
          if ((uVar5 >> 0x10 == 0) && (uVar5 * (uVar11 & 0xffff) <= (uVar3 >> 0x10 | uVar9 << 0x10))
             ) break;
          uVar9 = uVar9 + uVar10;
          uVar5 = uVar5 - 1;
        } while (uVar9 >> 0x10 == 0);
        uVar14 = (uVar3 >> 0x10 | uVar14 << 0x10) - uVar5 * uVar11;
        uVar4 = __aeabi_uidiv(uVar14,uVar10);
        uVar9 = uVar14 - uVar4 * uVar10;
        do {
          if ((uVar4 >> 0x10 == 0) &&
             (uVar4 * (uVar11 & 0xffff) <= (uVar3 & 0xffff | uVar9 << 0x10))) break;
          uVar9 = uVar9 + uVar10;
          uVar4 = uVar4 - 1;
        } while (uVar9 < 0x10000);
        uVar11 = (uVar3 & 0xffff | uVar14 * 0x10000) - uVar4 * uVar11 >> iVar12;
        uVar4 = uVar4 + uVar5 * 0x10000;
      }
      if (maybe_rem != (__u64)0x0) {
        *(uint *)maybe_rem = uVar11;
        *(undefined4 *)((int)maybe_rem + 4) = 0;
        return CONCAT44(uVar6,uVar4);
      }
      goto LAB_000291c8;
    }
    iVar12 = LZCOUNT(uVar9);
    if (iVar12 == 0) {
      uVar6 = 0;
      uVar4 = 1;
      if (maybe_rem != (__u64)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg4(r4)] */
        *(uint *)maybe_rem = uVar3 - uVar11;
        *(uint *)((int)maybe_rem + 4) = uVar10 - (uVar9 + (uVar3 < uVar11));
        return 1;
      }
      goto LAB_000291c8;
    }
    uVar7 = -iVar12 & 0x1f;
    uVar4 = uVar10 >> uVar7;
    uVar15 = uVar11 >> uVar7 | uVar9 << iVar12;
                    /* Unresolved local var: u32 v@[DW_OP_reg8(r8)]
                       Unresolved local var: u32 b@[???]
                       Unresolved local var: u32 un64@[???]
                       Unresolved local var: u32 un10@[???]
                       Unresolved local var: u5 s@[???]
                       Unresolved local var: u32 vn1@[???]
                       Unresolved local var: u32 q1@[???]
                       Unresolved local var: u32 rhat@[???]
                       Unresolved local var: u32 un0@[???]
                       Unresolved local var: u32 un1@[???]
                       Unresolved local var: u32 vn0@[???]
                       Unresolved local var: u32 un21@[???]
                       Unresolved local var: u32 q0@[???] */
    uVar8 = LZCOUNT(uVar15);
    uVar7 = uVar3 >> uVar7 | uVar10 << iVar12;
    uVar13 = uVar8 & 0x1f;
    if (uVar13 != 0) {
      uVar15 = uVar15 << uVar13;
      uVar4 = uVar4 << uVar13 | uVar7 >> (-uVar8 & 0x1f);
      uVar7 = uVar7 << uVar13;
    }
    uVar8 = uVar15 >> 0x10;
    uVar6 = __aeabi_uidiv(uVar4,uVar8);
    uVar13 = uVar4 - uVar6 * uVar8;
    do {
      if ((uVar6 >> 0x10 == 0) && (uVar6 * (uVar15 & 0xffff) <= (uVar7 >> 0x10 | uVar13 << 0x10)))
      break;
      uVar13 = uVar13 + uVar8;
      uVar6 = uVar6 - 1;
    } while (uVar13 >> 0x10 == 0);
    uVar14 = (uVar7 >> 0x10 | uVar4 << 0x10) - uVar6 * uVar15;
    uVar4 = __aeabi_uidiv(uVar14,uVar8);
    uVar13 = uVar14 - uVar4 * uVar8;
    do {
      if ((uVar4 >> 0x10 == 0) && (uVar4 * (uVar15 & 0xffff) <= (uVar7 & 0xffff | uVar13 << 0x10)))
      break;
      uVar13 = uVar13 + uVar8;
      uVar4 = uVar4 - 1;
    } while (uVar13 < 0x10000);
    uVar4 = uVar4 + uVar6 * 0x10000;
    uVar1 = (ulonglong)uVar4 * (b & 0xffffffff);
    uVar15 = (uint)uVar1;
    lVar2 = (ulonglong)uVar4 * (ulonglong)uVar9 + (uVar1 >> 0x20);
    iVar12 = (int)lVar2;
    if (((int)((ulonglong)lVar2 >> 0x20) != 0) || (a < CONCAT44(iVar12,uVar15))) {
                    /* Unresolved local var: struct_{_u32,_u1_} sub_mid2@[???]
                       Unresolved local var: struct_{_u32,_u1_} sub_lo@[???] */
      bVar16 = uVar11 <= uVar15;
      uVar15 = uVar15 - uVar11;
      uVar4 = uVar4 - 1;
      iVar12 = iVar12 - ((bVar16 ^ 1) + uVar9);
    }
    if (maybe_rem != (__u64)0x0) {
                    /* Unresolved local var: u64 * rem@[DW_OP_reg4(r4)]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_hi2@[???]
                       Unresolved local var: struct_{_u32,_u1_} rem_lo@[???] */
      *(uint *)maybe_rem = uVar3 - uVar15;
      *(uint *)((int)maybe_rem + 4) = (uVar10 - iVar12) - (uVar15 <= uVar3 ^ 1);
    }
  }
  else {
    uVar4 = 0;
    if (maybe_rem != (__u64)0x0) {
      *maybe_rem = a;
    }
  }
  uVar6 = 0;
LAB_000291c8:
  return CONCAT44(uVar6,uVar4);
}

