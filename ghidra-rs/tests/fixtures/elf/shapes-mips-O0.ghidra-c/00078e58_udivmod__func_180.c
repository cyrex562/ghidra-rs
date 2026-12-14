
u128 * udivmod__func_180(u128 *__return_storage_ptr__,u128 a_,u128 b_,__u128 maybe_rem)

{
  longlong lVar1;
  ulonglong uVar2;
  bool bVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  uint uVar7;
  int iVar8;
  u128 *puVar9;
  u128 *puVar10;
  u128 *in_a1;
  uint uVar11;
  u128 *in_t0;
  uint uVar12;
  int iVar13;
  u128 *puVar14;
  u128 *in_t1;
  uint uVar15;
  uint uVar16;
  u128 *puVar17;
  u128 *in_t2;
  u128 *in_t3;
  u128 *puVar18;
  uint *in_t4;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  u128 *puVar23;
  uint uVar24;
  uint uVar25;
  u128 *puVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  u64 uVar34;
  u128 *local_34;
  
                    /* Unresolved local var: u64[2] q@[???]
                       Unresolved local var: u64[2] b@[???]
                       Unresolved local var: u64[2] a@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u6 sr@[???]
                       Unresolved local var: u64 bn_hi@[???]
                       Unresolved local var: u64 a1@[???]
                       Unresolved local var: u64 a2@[???]
                       Unresolved local var: u64 q_hat@[???]
                       Unresolved local var: u128 prod_lo@[???]
                       Unresolved local var: u64[2] prod_lo_parts@[???]
                       Unresolved local var: u64 p_lo@[???]
                       Unresolved local var: u128 prod_hi@[???]
                       Unresolved local var: u64[2] prod_hi_parts@[???]
                       Unresolved local var: struct_{_u64,_u1_} mid_add@[???]
                       Unresolved local var: u64 p_mid@[???]
                       Unresolved local var: u64[2] r@[???] */
  uVar29 = (uint)(a_._4_4_ < in_t3);
  if (((uint)a_._4_4_ ^ (uint)in_t3) == 0) {
    uVar29 = (uint)((u128 *)a_ < in_t2);
  }
  uVar24 = (uint)(in_a1 < in_t1);
  if (in_a1 == in_t1) {
    uVar24 = (uint)(__return_storage_ptr__ < in_t0);
  }
  if ((u128 *)a_ == in_t2 && ((uint)a_._4_4_ ^ (uint)in_t3) == 0) {
    uVar29 = uVar24;
  }
  if (uVar29 != 0) {
    if (in_t4 == (uint *)0x0) {
      return (u128 *)0x0;
    }
                    /* Unresolved local var: u128 * rem@[DW_OP_reg12(t4)] */
    *in_t4 = (uint)__return_storage_ptr__;
    in_t4[1] = (uint)in_a1;
    in_t4[2] = (uint)(u128 *)a_;
    in_t4[3] = (uint)a_._4_4_;
    return (u128 *)0x0;
  }
  if (in_t2 == (u128 *)0x0 && in_t3 == (u128 *)0x0) {
    bVar3 = a_._4_4_ < in_t1;
    if (a_._4_4_ == in_t1) {
      bVar3 = (u128 *)a_ < in_t0;
    }
    if (bVar3) {
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
      uVar29 = LZCOUNT(in_t0) + 0x20;
      if (in_t1 != (u128 *)0x0) {
        uVar29 = LZCOUNT(in_t1);
      }
      uVar27 = uVar29 & 0x20;
      uVar24 = uVar29 ^ 0x1f;
      if (uVar29 != 0) {
        uVar20 = -uVar29;
        uVar22 = (uint)__return_storage_ptr__ >> 1;
        iVar8 = (int)in_a1 << 1;
        uVar19 = (uint)in_t0 >> 1;
        puVar23 = (u128 *)((int)in_t0 << (uVar29 & 0x1f));
        uVar16 = (uint)__return_storage_ptr__ >> (uVar20 & 0x1f);
        uVar15 = (uint)in_a1 >> (uVar20 & 0x1f);
        puVar10 = (u128 *)((int)__return_storage_ptr__ << (uVar29 & 0x1f));
        uVar31 = (int)(u128 *)a_ << (uVar29 & 0x1f);
        uVar25 = uVar15;
        if ((uVar20 & 0x20) != 0) {
          uVar25 = 0;
        }
        in_t0 = puVar23;
        __return_storage_ptr__ = puVar10;
        in_t1 = (u128 *)((int)in_t1 << (uVar29 & 0x1f) | uVar19 >> (uVar24 & 0x1f));
        in_a1 = (u128 *)((int)in_a1 << (uVar29 & 0x1f) | uVar22 >> (uVar24 & 0x1f));
        if (uVar27 != 0) {
          __return_storage_ptr__ = (u128 *)0x0;
          in_t0 = (u128 *)0x0;
          in_t1 = puVar23;
          in_a1 = puVar10;
        }
        uVar19 = iVar8 << ((uVar20 & 0x3f ^ 0x1f) & 0x1f) | uVar16;
        if ((uVar20 & 0x20) != 0) {
          uVar19 = uVar15;
        }
        uVar20 = uVar31;
        uVar24 = (int)a_._4_4_ << (uVar29 & 0x1f) | ((uint)(u128 *)a_ >> 1) >> (uVar24 & 0x1f);
        if (uVar27 != 0) {
          uVar20 = 0;
          uVar24 = uVar31;
        }
        a_._4_4_ = (u128 *)(uVar25 | uVar24);
        a_._0_4_ = (u128 *)(uVar19 | uVar20);
      }
      uVar32 = __udivdi3(CONCAT44(a_._4_4_,(u128 *)a_),ZEXT48(in_t1));
      lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t1);
      puVar10 = (u128 *)lVar1;
      iVar8 = (int)a_._4_4_ +
              (-(uint)((u128 *)a_ < puVar10) -
              ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar32 >> 0x20) * (int)in_t1));
      uVar24 = (int)(u128 *)a_ - (int)puVar10;
      do {
        iVar13 = (int)(uVar32 >> 0x20);
        if (iVar13 == 0) {
          lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t0);
          uVar20 = (uint)((ulonglong)lVar1 >> 0x20);
          bVar3 = uVar24 < uVar20;
          if (uVar20 == uVar24) {
            bVar3 = in_a1 < (u128 *)lVar1;
          }
          if (!bVar3) break;
        }
        uVar32 = CONCAT44(iVar13 - (uint)((int)uVar32 == 0),(int)uVar32 + -1);
        iVar13 = iVar8 + (uint)(uVar24 + (int)in_t1 < uVar24);
        iVar8 = 0;
        uVar24 = uVar24 + (int)in_t1;
      } while (iVar13 == 0);
      lVar1 = uVar32 * CONCAT44(in_t1,in_t0);
      puVar10 = (u128 *)lVar1;
      uVar20 = (int)in_a1 - (int)puVar10;
      iVar8 = (int)(u128 *)a_ + (-(uint)(in_a1 < puVar10) - (int)((ulonglong)lVar1 >> 0x20));
      uVar32 = __udivdi3(CONCAT44(iVar8,uVar20),ZEXT48(in_t1));
      lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t1);
      uVar24 = (uint)lVar1;
      iVar8 = (iVar8 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar32 >> 0x20) * (int)in_t1)) -
              (uint)(uVar20 < uVar24);
      uVar24 = uVar20 - uVar24;
      do {
        iVar13 = (int)(uVar32 >> 0x20);
        if (iVar13 == 0) {
          lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t0);
          uVar25 = (uint)((ulonglong)lVar1 >> 0x20);
          bVar3 = uVar24 < uVar25;
          if (uVar25 == uVar24) {
            bVar3 = __return_storage_ptr__ < (u128 *)lVar1;
          }
          if (!bVar3) break;
        }
        uVar32 = CONCAT44(iVar13 - (uint)((int)uVar32 == 0),(int)uVar32 + -1);
        iVar13 = iVar8 + (uint)(uVar24 + (int)in_t1 < uVar24);
        iVar8 = 0;
        uVar24 = uVar24 + (int)in_t1;
      } while (iVar13 == 0);
      puVar23 = (u128 *)uVar32;
      lVar1 = uVar32 * CONCAT44(in_t1,in_t0);
      puVar10 = (u128 *)lVar1;
      uVar20 = (uVar20 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(__return_storage_ptr__ < puVar10)
      ;
      uVar25 = uVar20 >> (uVar29 & 0x1f);
      uVar24 = uVar25;
      uVar29 = uVar20 * 2 << ((uVar29 ^ 0x1f) & 0x1f) |
               (uint)((int)__return_storage_ptr__ - (int)puVar10) >> (uVar29 & 0x1f);
      if (uVar27 != 0) {
        uVar24 = 0;
        uVar29 = uVar25;
      }
    }
    else {
      uVar34 = __udivdi3(CONCAT44(a_._4_4_,(u128 *)a_),CONCAT44(in_t1,in_t0));
      lVar1 = uVar34 * CONCAT44(in_t1,in_t0);
      puVar10 = (u128 *)lVar1;
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
      uVar24 = (int)(u128 *)a_ - (int)puVar10;
      uVar29 = LZCOUNT(in_t0) + 0x20;
      if (in_t1 != (u128 *)0x0) {
        uVar29 = LZCOUNT(in_t1);
      }
      uVar27 = (int)a_._4_4_ + (-(uint)((u128 *)a_ < puVar10) - (int)((ulonglong)lVar1 >> 0x20));
      uVar25 = uVar29 & 0x20;
      uVar20 = uVar29 ^ 0x1f;
      local_34 = in_a1;
      if (uVar29 != 0) {
        uVar19 = -uVar29;
        uVar22 = (uint)in_t0 >> 1;
        uVar31 = (uint)__return_storage_ptr__ >> 1;
        puVar10 = (u128 *)((int)in_t0 << (uVar29 & 0x1f));
        uVar15 = (uint)__return_storage_ptr__ >> (uVar19 & 0x1f);
        puVar23 = (u128 *)((int)__return_storage_ptr__ << (uVar29 & 0x1f));
        uVar16 = (uint)in_a1 >> (uVar19 & 0x1f);
        in_t0 = puVar10;
        in_t1 = (u128 *)((int)in_t1 << (uVar29 & 0x1f) | uVar22 >> (uVar20 & 0x1f));
        if (uVar25 != 0) {
          in_t0 = (u128 *)0x0;
          in_t1 = puVar10;
        }
        uVar22 = uVar16;
        if ((uVar19 & 0x20) != 0) {
          uVar22 = 0;
        }
        __return_storage_ptr__ = puVar23;
        local_34 = (u128 *)((int)in_a1 << (uVar29 & 0x1f) | uVar31 >> (uVar20 & 0x1f));
        if (uVar25 != 0) {
          __return_storage_ptr__ = (u128 *)0x0;
          local_34 = puVar23;
        }
        uVar12 = uVar24 << (uVar29 & 0x1f);
        uVar31 = ((int)in_a1 << 1) << ((uVar19 & 0x3f ^ 0x1f) & 0x1f) | uVar15;
        if ((uVar19 & 0x20) != 0) {
          uVar31 = uVar16;
        }
        uVar19 = uVar12;
        uVar27 = uVar27 << (uVar29 & 0x1f) | (uVar24 >> 1) >> (uVar20 & 0x1f);
        if (uVar25 != 0) {
          uVar19 = 0;
          uVar27 = uVar12;
        }
        uVar27 = uVar27 | uVar22;
        uVar24 = uVar19 | uVar31;
      }
      uVar32 = __udivdi3(CONCAT44(uVar27,uVar24),ZEXT48(in_t1));
      lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t1);
      uVar20 = (uint)lVar1;
      iVar8 = (uVar27 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar32 >> 0x20) * (int)in_t1)) -
              (uint)(uVar24 < uVar20);
      uVar27 = uVar24 - uVar20;
      do {
        iVar13 = (int)(uVar32 >> 0x20);
        if (iVar13 == 0) {
          lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t0);
          uVar20 = (uint)((ulonglong)lVar1 >> 0x20);
          bVar3 = uVar27 < uVar20;
          if (uVar20 == uVar27) {
            bVar3 = local_34 < (u128 *)lVar1;
          }
          if (!bVar3) break;
        }
        uVar32 = CONCAT44(iVar13 - (uint)((int)uVar32 == 0),(int)uVar32 + -1);
        iVar13 = iVar8 + (uint)(uVar27 + (int)in_t1 < uVar27);
        iVar8 = 0;
        uVar27 = uVar27 + (int)in_t1;
      } while (iVar13 == 0);
      lVar1 = uVar32 * CONCAT44(in_t1,in_t0);
      puVar10 = (u128 *)lVar1;
      uVar27 = (int)local_34 - (int)puVar10;
      iVar8 = (uVar24 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(local_34 < puVar10);
      uVar32 = __udivdi3(CONCAT44(iVar8,uVar27),ZEXT48(in_t1));
      lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t1);
      uVar24 = (uint)lVar1;
      iVar8 = (iVar8 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar32 >> 0x20) * (int)in_t1)) -
              (uint)(uVar27 < uVar24);
      uVar24 = uVar27 - uVar24;
      do {
        iVar13 = (int)(uVar32 >> 0x20);
        if (iVar13 == 0) {
          lVar1 = (uVar32 & 0xffffffff) * ZEXT48(in_t0);
          uVar20 = (uint)((ulonglong)lVar1 >> 0x20);
          bVar3 = uVar24 < uVar20;
          if (uVar20 == uVar24) {
            bVar3 = __return_storage_ptr__ < (u128 *)lVar1;
          }
          if (!bVar3) break;
        }
        uVar32 = CONCAT44(iVar13 - (uint)((int)uVar32 == 0),(int)uVar32 + -1);
        iVar13 = iVar8 + (uint)(uVar24 + (int)in_t1 < uVar24);
        iVar8 = 0;
        uVar24 = uVar24 + (int)in_t1;
      } while (iVar13 == 0);
      puVar23 = (u128 *)uVar32;
      lVar1 = uVar32 * CONCAT44(in_t1,in_t0);
      puVar10 = (u128 *)lVar1;
      uVar27 = (uVar27 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(__return_storage_ptr__ < puVar10)
      ;
      uVar20 = uVar27 >> (uVar29 & 0x1f);
      uVar24 = uVar20;
      uVar29 = uVar27 * 2 << ((uVar29 ^ 0x1f) & 0x1f) |
               (uint)((int)__return_storage_ptr__ - (int)puVar10) >> (uVar29 & 0x1f);
      if (uVar25 != 0) {
        uVar24 = 0;
        uVar29 = uVar20;
      }
    }
    if (in_t4 == (uint *)0x0) {
      return puVar23;
    }
    *in_t4 = uVar29;
    in_t4[1] = uVar24;
    in_t4[3] = 0;
    in_t4[2] = 0;
    return puVar23;
  }
  uVar29 = LZCOUNT(in_t2) + 0x20;
  if (in_t3 != (u128 *)0x0) {
    uVar29 = LZCOUNT(in_t3);
  }
  if (uVar29 == 0) {
    if (in_t4 == (uint *)0x0) {
      return (u128 *)0x1;
    }
                    /* Unresolved local var: u128 * rem@[DW_OP_reg12(t4)] */
    *in_t4 = (int)__return_storage_ptr__ - (int)in_t0;
    in_t4[2] = ((int)(u128 *)a_ - (int)in_t2) - uVar24;
    in_t4[1] = (int)in_a1 + (-(uint)(__return_storage_ptr__ < in_t0) - (int)in_t1);
    in_t4[3] = (int)a_._4_4_ +
               ((-(uint)((u128 *)a_ < in_t2) - (int)in_t3) -
               (uint)((uint)((int)(u128 *)a_ - (int)in_t2) < uVar24));
    return (u128 *)0x1;
  }
  uVar24 = -uVar29;
  uVar19 = (uint)in_t1 >> (uVar24 & 0x1f);
  uVar22 = uVar24 & 0x20;
  uVar25 = (uint)a_._4_4_ >> (uVar24 & 0x1f);
  uVar31 = uVar24 & 0x3f ^ 0x1f;
  uVar20 = uVar19;
  uVar27 = ((int)in_t1 << 1) << (uVar31 & 0x1f) | (uint)in_t0 >> (uVar24 & 0x1f);
  if (uVar22 != 0) {
    uVar20 = 0;
    uVar27 = uVar19;
  }
  uVar15 = (int)in_t2 << (uVar29 & 0x1f);
  uVar16 = uVar15;
  uVar19 = (int)in_t3 << (uVar29 & 0x1f) | ((uint)in_t2 >> 1) >> ((uVar29 ^ 0x1f) & 0x1f);
  if ((uVar29 & 0x20) != 0) {
    uVar16 = 0;
    uVar19 = uVar15;
  }
  uVar20 = uVar20 | uVar19;
  uVar27 = uVar27 | uVar16;
  uVar15 = (int)(u128 *)a_ << (uVar29 & 0x1f);
  uVar12 = (uint)in_a1 >> (uVar24 & 0x1f);
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
  uVar16 = uVar15;
  uVar19 = (int)a_._4_4_ << (uVar29 & 0x1f) | ((uint)(u128 *)a_ >> 1) >> ((uVar29 ^ 0x1f) & 0x1f);
  if ((uVar29 & 0x20) != 0) {
    uVar16 = 0;
    uVar19 = uVar15;
  }
  uVar15 = ((int)a_._4_4_ << 1) << (uVar31 & 0x1f) | (uint)(u128 *)a_ >> (uVar24 & 0x1f);
  uVar29 = ((int)in_a1 << 1) << (uVar31 & 0x1f) | (uint)__return_storage_ptr__ >> (uVar24 & 0x1f);
  uVar24 = uVar12;
  if (uVar22 != 0) {
    uVar24 = 0;
    uVar15 = uVar25;
    uVar29 = uVar12;
  }
  uVar31 = LZCOUNT(uVar27) + 0x20;
  if (uVar20 != 0) {
    uVar31 = LZCOUNT(uVar20);
  }
  uVar24 = uVar24 | uVar19;
  if (uVar22 != 0) {
    uVar25 = 0;
  }
  uVar29 = uVar29 | uVar16;
  if (uVar31 != 0) {
    uVar19 = -uVar31;
    uVar21 = uVar31 ^ 0x1f;
    uVar12 = uVar29 >> 1;
    uVar16 = uVar27 >> 1;
    uVar28 = uVar27 << (uVar31 & 0x1f);
    uVar27 = uVar24 >> (uVar19 & 0x1f);
    uVar30 = uVar29 << (uVar31 & 0x1f);
    uVar22 = uVar27;
    if ((uVar19 & 0x20) != 0) {
      uVar22 = 0;
    }
    uVar11 = uVar15 << (uVar31 & 0x1f);
    uVar7 = (uVar24 << 1) << ((uVar19 & 0x3f ^ 0x1f) & 0x1f) | uVar29 >> (uVar19 & 0x1f);
    if ((uVar19 & 0x20) != 0) {
      uVar7 = uVar27;
    }
    uVar27 = uVar28;
    uVar29 = uVar30;
    uVar20 = uVar20 << (uVar31 & 0x1f) | uVar16 >> (uVar21 & 0x1f);
    uVar24 = uVar24 << (uVar31 & 0x1f) | uVar12 >> (uVar21 & 0x1f);
    uVar19 = uVar11;
    uVar25 = uVar25 << (uVar31 & 0x1f) | (uVar15 >> 1) >> (uVar21 & 0x1f);
    if ((uVar31 & 0x20) != 0) {
      uVar19 = 0;
      uVar29 = 0;
      uVar27 = 0;
      uVar20 = uVar28;
      uVar24 = uVar30;
      uVar25 = uVar11;
    }
    uVar25 = uVar22 | uVar25;
    uVar15 = uVar7 | uVar19;
  }
  uVar32 = __udivdi3(CONCAT44(uVar25,uVar15),(ulonglong)uVar20);
  lVar1 = (uVar32 & 0xffffffff) * (ulonglong)uVar20;
  uVar19 = (uint)lVar1;
  iVar8 = (uVar25 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar32 >> 0x20) * uVar20)) -
          (uint)(uVar15 < uVar19);
  uVar25 = uVar15 - uVar19;
  do {
    iVar13 = (int)(uVar32 >> 0x20);
    if (iVar13 == 0) {
      lVar1 = (uVar32 & 0xffffffff) * (ulonglong)uVar27;
      uVar19 = (uint)((ulonglong)lVar1 >> 0x20);
      bVar3 = uVar25 < uVar19;
      if (uVar19 == uVar25) {
        bVar3 = uVar24 < (uint)lVar1;
      }
      if (!bVar3) break;
    }
    uVar32 = CONCAT44(iVar13 - (uint)((int)uVar32 == 0),(int)uVar32 + -1);
    iVar13 = iVar8 + (uint)(uVar25 + uVar20 < uVar25);
    iVar8 = 0;
    uVar25 = uVar25 + uVar20;
  } while (iVar13 == 0);
  lVar1 = uVar32 * CONCAT44(uVar20,uVar27);
  uVar25 = (uint)lVar1;
  uVar19 = uVar24 - uVar25;
  iVar8 = (uVar15 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(uVar24 < uVar25);
  uVar33 = __udivdi3(CONCAT44(iVar8,uVar19),(ulonglong)uVar20);
  lVar1 = (uVar33 & 0xffffffff) * (ulonglong)uVar20;
  uVar24 = (uint)lVar1;
  iVar8 = (iVar8 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar33 >> 0x20) * uVar20)) -
          (uint)(uVar19 < uVar24);
  uVar24 = uVar19 - uVar24;
  do {
    iVar13 = (int)(uVar33 >> 0x20);
    if (iVar13 == 0) {
      lVar1 = (uVar33 & 0xffffffff) * (ulonglong)uVar27;
      uVar25 = (uint)((ulonglong)lVar1 >> 0x20);
      bVar3 = uVar24 < uVar25;
      if (uVar25 == uVar24) {
        bVar3 = uVar29 < (uint)lVar1;
      }
      if (!bVar3) break;
    }
    uVar33 = CONCAT44(iVar13 - (uint)((int)uVar33 == 0),(int)uVar33 + -1);
    iVar13 = iVar8 + (uint)(uVar24 + uVar20 < uVar24);
    iVar8 = 0;
    uVar24 = uVar24 + uVar20;
  } while (iVar13 == 0);
  puVar9 = (u128 *)uVar33;
  uVar27 = (int)(uVar33 >> 0x20) + (int)uVar32;
  uVar32 = ZEXT48(in_t0) * (uVar33 & 0xffffffff);
  puVar10 = (u128 *)uVar32;
  uVar29 = (uint)(ZEXT48(in_t3) * (ulonglong)uVar27);
  uVar2 = ZEXT48(in_t2) * (uVar33 & 0xffffffff);
  puVar23 = (u128 *)uVar2;
  lVar1 = ZEXT48(in_t3) * (uVar33 & 0xffffffff) + (uVar2 >> 0x20);
  lVar6 = lVar1 + ZEXT48(in_t2) * (ulonglong)uVar27;
  puVar26 = (u128 *)lVar6;
  lVar4 = ZEXT48(in_t1) * (uVar33 & 0xffffffff) + (uVar32 >> 0x20);
  lVar5 = ZEXT48(in_t0) * (ulonglong)uVar27 + lVar4;
  puVar18 = (u128 *)lVar5;
  uVar24 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar25 = uVar29 + uVar24;
  uVar20 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar4 = ZEXT48(in_t1) * (ulonglong)uVar27 +
          (ulonglong)CONCAT14(uVar20 < (uint)((ulonglong)lVar4 >> 0x20),uVar20) +
          CONCAT44(puVar26,puVar23);
  puVar14 = (u128 *)lVar4;
  puVar17 = (u128 *)((ulonglong)lVar4 >> 0x20);
  bVar3 = puVar17 < puVar26;
  if (puVar17 == puVar26) {
    bVar3 = puVar14 < puVar23;
  }
  if (uVar25 == -(uint)bVar3 &&
      (int)(ZEXT48(in_t3) * (ulonglong)uVar27 >> 0x20) +
      (uint)(uVar24 < (uint)((ulonglong)lVar1 >> 0x20)) + (uint)(uVar25 < uVar29) == -(uint)bVar3) {
    bVar3 = a_._4_4_ < puVar17;
    if (((uint)puVar17 ^ (uint)a_._4_4_) == 0) {
      bVar3 = (u128 *)a_ < puVar14;
    }
    if (!bVar3) {
      if (puVar14 != (u128 *)a_ || ((uint)puVar17 ^ (uint)a_._4_4_) != 0) goto LAB_000793c4;
      bVar3 = in_a1 < puVar18;
      if (puVar18 == in_a1) {
        bVar3 = __return_storage_ptr__ < puVar10;
      }
      if (!bVar3) goto LAB_000793c4;
    }
  }
                    /* Unresolved local var: struct_{_u64,_u1_} sub_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} sub_mid2@[???] */
  puVar23 = (u128 *)((int)puVar18 + (-(uint)(puVar10 < in_t0) - (int)in_t1));
  bVar3 = puVar18 < puVar23;
  if (puVar23 == puVar18) {
    bVar3 = puVar10 < (u128 *)((int)puVar10 - (int)in_t0);
  }
  puVar9 = (u128 *)((int)puVar9 + -1);
  puVar18 = (u128 *)-(uint)bVar3;
  lVar4 = lVar4 + CONCAT44((int)puVar18 + (-(uint)(puVar18 < in_t2) - (int)in_t3),
                           (int)puVar18 - (int)in_t2);
  puVar10 = (u128 *)((int)puVar10 - (int)in_t0);
  puVar18 = puVar23;
LAB_000793c4:
  if (in_t4 != (uint *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg14(t6)]
                       Unresolved local var: struct_{_u64,_u1_} rem_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi2@[???] */
    puVar23 = (u128 *)((int)in_a1 + (-(uint)(__return_storage_ptr__ < puVar10) - (int)puVar18));
    *in_t4 = (uint)((int)__return_storage_ptr__ - (int)puVar10);
    in_t4[1] = (uint)puVar23;
    bVar3 = in_a1 < puVar23;
    if (puVar23 == in_a1) {
      bVar3 = __return_storage_ptr__ < (u128 *)((int)__return_storage_ptr__ - (int)puVar10);
    }
    uVar29 = (int)(u128 *)a_ - (int)(u128 *)lVar4;
    in_t4[2] = uVar29 - bVar3;
    in_t4[3] = (int)a_._4_4_ +
               ((-(uint)((u128 *)a_ < (u128 *)lVar4) - (int)((ulonglong)lVar4 >> 0x20)) -
               (uint)(uVar29 < bVar3));
  }
  return puVar9;
}

