
/* WARNING: Type propagation algorithm not settling */

u128 * udivmod__func_180(u128 *__return_storage_ptr__,u128 *a_,u128 *b_,__u128 maybe_rem)

{
  uint uVar1;
  bool bVar2;
  undefined1 uVar3;
  uint uVar4;
  uint uVar5;
  undefined1 uVar6;
  uint uVar7;
  bool bVar8;
  undefined4 in_register_00000018;
  int iVar11;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar12;
  int iVar13;
  undefined4 in_register_00000020;
  uint uVar17;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  undefined4 in_register_00000028;
  longlong lVar18;
  uint uVar19;
  uint uVar20;
  undefined4 in_register_00000030;
  uint uVar21;
  uint uVar22;
  ulonglong in_r7;
  ulonglong uVar23;
  ulonglong in_r8;
  uint uVar24;
  ulonglong in_r9;
  ulonglong in_r10;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  ulonglong uVar33;
  longlong lVar34;
  ulonglong uVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  u128 *puVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  bool bVar42;
  bool bVar43;
  u64 uVar44;
  int *in_stack_00000008;
  undefined4 in_stack_ffffff38;
  undefined4 in_stack_ffffff3c;
  undefined4 in_stack_ffffff40;
  undefined4 in_stack_ffffff44;
  
  uVar41 = CONCAT44(in_register_00000030,maybe_rem);
  uVar40 = CONCAT44(in_register_00000028,b_);
  uVar16 = CONCAT44(in_register_00000020,a_);
                    /* Unresolved local var: u64[2] a@[???]
                       Unresolved local var: u64[2] b@[???]
                       Unresolved local var: u64[2] q@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u6 sr@[???]
                       Unresolved local var: u64 bn_hi@[???]
                       Unresolved local var: u64 a2@[???]
                       Unresolved local var: u64 a1@[???]
                       Unresolved local var: u64[2] r@[???]
                       Unresolved local var: u64 q_hat@[???]
                       Unresolved local var: u128 prod_lo@[???]
                       Unresolved local var: u64[2] prod_lo_parts@[???]
                       Unresolved local var: struct_{_u64,_u1_} mid_add@[???]
                       Unresolved local var: u64 p_mid@[???]
                       Unresolved local var: u64 p_lo@[???]
                       Unresolved local var: u128 prod_hi@[???]
                       Unresolved local var: u64[2] prod_hi_parts@[???] */
  uVar10 = CONCAT44(in_register_00000018,__return_storage_ptr__);
  uVar39 = in_r7 & 0xffffffff;
  uVar9 = ZEXT48(__return_storage_ptr__);
  bVar42 = true;
  if (uVar9 < uVar39) {
    if (ZEXT48(a_) < (in_r8 & 0xffffffff)) goto LAB_00080654;
LAB_000806c8:
    bVar43 = false;
    if (uVar9 != uVar39) goto LAB_000806d0;
LAB_00080658:
    bVar42 = bVar43;
    bVar43 = ZEXT48(b_) == (in_r9 & 0xffffffff);
    if (ZEXT48(b_) < (in_r9 & 0xffffffff)) goto LAB_00080664;
LAB_000806e0:
    bVar2 = false;
    if ((in_r10 & 0xffffffff) <= ZEXT48(maybe_rem)) goto LAB_000806ec;
LAB_0008066c:
    bVar8 = true;
    if (bVar43) goto LAB_00080670;
LAB_000806f4:
    if (uVar16 == in_r8 && uVar10 == in_r7) {
LAB_00080680:
      bVar42 = bVar2;
    }
  }
  else {
    bVar42 = false;
    if ((in_r8 & 0xffffffff) <= ZEXT48(a_)) goto LAB_000806c8;
LAB_00080654:
    bVar43 = true;
    if (uVar9 == uVar39) goto LAB_00080658;
LAB_000806d0:
    bVar43 = ZEXT48(b_) == (in_r9 & 0xffffffff);
    if ((in_r9 & 0xffffffff) <= ZEXT48(b_)) goto LAB_000806e0;
LAB_00080664:
    bVar2 = true;
    if (ZEXT48(maybe_rem) < (in_r10 & 0xffffffff)) goto LAB_0008066c;
LAB_000806ec:
    bVar8 = false;
    if (!bVar43) goto LAB_000806f4;
LAB_00080670:
    bVar2 = bVar8;
    if (uVar16 == in_r8 && uVar10 == in_r7) goto LAB_00080680;
  }
  if (bVar42) {
    if (in_stack_00000008 != (int *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg21(r21)] */
      *in_stack_00000008 = (int)__return_storage_ptr__;
      in_stack_00000008[1] = (int)a_;
      in_stack_00000008[2] = (int)b_;
      in_stack_00000008[3] = (int)maybe_rem;
    }
    return (u128 *)0x0;
  }
  uVar19 = (uint)in_r10;
  uVar20 = (uint)in_r9;
  if (in_r8 == 0 && in_r7 == 0) {
    uVar3 = true;
    uVar6 = true;
    if (ZEXT48(__return_storage_ptr__) < (in_r9 & 0xffffffff)) {
      if (ZEXT48(a_) < (in_r10 & 0xffffffff)) goto joined_r0x000807f0;
    }
    else {
      uVar6 = false;
      if (ZEXT48(a_) < (in_r10 & 0xffffffff)) goto joined_r0x000807f0;
    }
    uVar3 = false;
joined_r0x000807f0:
    if (ZEXT48(__return_storage_ptr__) != (in_r9 & 0xffffffff)) {
      uVar3 = uVar6;
    }
    if ((bool)uVar3) {
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
      if ((in_r9 & 0xffffffff) == 0) {
        lVar18 = LZCOUNT(uVar19) + 0x20;
      }
      else {
        lVar18 = LZCOUNT(uVar20);
      }
      uVar24 = (uint)lVar18;
      uVar30 = uVar24 - 0x20;
      if (lVar18 != 0) {
        uVar22 = 0x20 - uVar24;
        uVar29 = -uVar24 & 0x3f;
        in_r9 = (ulonglong)
                (uVar20 << (uVar24 & 0x3f) | uVar19 >> (uVar22 & 0x3f) | uVar19 << (uVar30 & 0x3f));
        uVar40 = (ulonglong)
                 ((int)b_ << (uVar24 & 0x3f) | (uint)maybe_rem >> (uVar22 & 0x3f) |
                 (int)maybe_rem << (uVar30 & 0x3f));
        in_r10 = (ulonglong)(uVar19 << (uVar24 & 0x3f));
        uVar10 = (ulonglong)
                 ((uint)b_ >> uVar29 |
                 (int)__return_storage_ptr__ << (uVar24 & 0x3f) | (uint)a_ >> (uVar22 & 0x3f) |
                 (int)a_ << (uVar30 & 0x3f));
        uVar16 = (ulonglong)
                 ((uint)maybe_rem >> uVar29 | (int)b_ << (0x20 - uVar29 & 0x3f) |
                  (uint)b_ >> (uVar29 - 0x20 & 0x3f) | (int)a_ << (uVar24 & 0x3f));
        uVar41 = (ulonglong)(uint)((int)maybe_rem << (uVar24 & 0x3f));
      }
      uVar39 = uVar10;
      uVar9 = uVar16;
      uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                         CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
      iVar12 = (int)(uVar44 >> 0x20);
      uVar39 = CONCAT44((int)(uVar39 >> 0x20),iVar12);
      uVar9 = CONCAT44((int)(uVar9 >> 0x20),(int)uVar44);
      iVar11 = (int)in_r9;
      uVar36 = (longlong)(int)uVar44 * (longlong)iVar11;
      uVar14 = uVar16 - uVar36;
      uVar10 = uVar10 - (((uVar44 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20) +
                         (longlong)iVar12 * (longlong)iVar11 + (ulonglong)(uVar16 < uVar36));
      do {
        bVar42 = true;
        iVar12 = (int)in_r10;
        if ((uVar9 & 0xffffffff) < 0x100000000) {
          bVar42 = false;
          lVar18 = -(ulonglong)(uVar39 == 0) - (uVar39 - 1);
          if ((uVar39 & 0xffffffff) != 0) goto LAB_00080f4c;
LAB_00080f2c:
          if (!bVar42) {
LAB_00080f58:
            uVar36 = ((uVar9 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                     (longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffff;
            bVar42 = true;
            bVar43 = true;
            if ((uVar14 & 0xffffffff) < uVar36) {
              bVar43 = false;
              if ((uVar40 & 0xffffffff) < ((longlong)(int)uVar9 * (longlong)iVar12 & 0xffffffffU))
              goto LAB_00080fa0;
            }
            else if ((uVar40 & 0xffffffff) < ((longlong)(int)uVar9 * (longlong)iVar12 & 0xffffffffU)
                    ) {
LAB_00080fa0:
              bVar42 = false;
            }
            if (uVar36 == (uVar14 & 0xffffffff)) {
              if (bVar42) break;
            }
            else if (bVar43) break;
          }
        }
        else {
          lVar18 = -(ulonglong)(uVar39 == 0) - (uVar39 - 1);
          if ((uVar39 & 0xffffffff) == 0) goto LAB_00080f2c;
LAB_00080f4c:
          if ((uVar39 + lVar18 & 0xffffffff) == 0) goto LAB_00080f58;
        }
        bVar42 = uVar9 != 0;
        uVar9 = uVar9 - 1;
        uVar39 = (uVar39 - 1) + (ulonglong)bVar42;
        bVar42 = CARRY8(uVar14,in_r9);
        uVar14 = uVar14 + in_r9;
        uVar10 = uVar10 + bVar42;
        bVar42 = (uVar14 & 0xffffffff) < 0x100000000;
        if (bVar42) {
          lVar18 = -(ulonglong)(uVar10 == 0) - (uVar10 - 1);
        }
        else {
          lVar18 = -(ulonglong)(uVar10 == 0) - (uVar10 - 1);
        }
        uVar36 = (ulonglong)!bVar42;
        if ((uVar10 & 0xffffffff) != 0) {
          uVar36 = uVar10 + lVar18;
        }
      } while ((uVar36 & 0xffffffff) == 0);
      uVar10 = (longlong)(int)uVar9 * (longlong)iVar12;
      uVar36 = uVar40 - uVar10;
      lVar34 = uVar16 - (((uVar9 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                         (longlong)(int)uVar9 * (longlong)iVar11 +
                         (longlong)(int)uVar39 * (longlong)iVar12 + (ulonglong)(uVar40 < uVar10));
      lVar18 = lVar34;
      uVar39 = uVar36;
      uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                         CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
      iVar13 = (int)(uVar44 >> 0x20);
      uVar9 = CONCAT44((int)((ulonglong)lVar18 >> 0x20),iVar13);
      uVar39 = CONCAT44((int)(uVar39 >> 0x20),(int)uVar44);
      uVar10 = (longlong)(int)uVar44 * (longlong)iVar11;
      uVar16 = uVar36 - uVar10;
      uVar10 = lVar34 - (((uVar44 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20) +
                         (longlong)iVar13 * (longlong)iVar11 + (ulonglong)(uVar36 < uVar10));
      do {
        bVar42 = true;
        if ((uVar39 & 0xffffffff) < 0x100000000) {
          bVar42 = false;
          lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
          if ((uVar9 & 0xffffffff) != 0) goto LAB_00081094;
LAB_00081074:
          if (!bVar42) {
LAB_000810a0:
            uVar40 = ((uVar39 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                     (longlong)(int)uVar9 * (longlong)iVar12 & 0xffffffff;
            bVar42 = true;
            bVar43 = true;
            if ((uVar16 & 0xffffffff) < uVar40) {
              bVar43 = false;
              if ((uVar41 & 0xffffffff) < ((longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffffU))
              goto LAB_000810e8;
            }
            else if ((uVar41 & 0xffffffff) <
                     ((longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffffU)) {
LAB_000810e8:
              bVar42 = false;
            }
            if (uVar40 == (uVar16 & 0xffffffff)) {
              if (bVar42) break;
            }
            else if (bVar43) break;
          }
        }
        else {
          lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
          if ((uVar9 & 0xffffffff) == 0) goto LAB_00081074;
LAB_00081094:
          if ((uVar9 + lVar18 & 0xffffffff) == 0) goto LAB_000810a0;
        }
        bVar42 = uVar39 != 0;
        uVar39 = uVar39 - 1;
        uVar9 = (uVar9 - 1) + (ulonglong)bVar42;
        bVar42 = CARRY8(uVar16,in_r9);
        uVar16 = uVar16 + in_r9;
        uVar10 = uVar10 + bVar42;
        bVar42 = (uVar16 & 0xffffffff) < 0x100000000;
        if ((uVar10 & 0xffffffff) != 0) {
          bVar42 = (int)uVar10 == 0;
        }
      } while (bVar42);
      puVar38 = (u128 *)0x0;
      uVar10 = (longlong)(int)uVar39 * (longlong)iVar12;
      uVar19 = (int)uVar36 -
               ((int)((uVar39 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) + (int)uVar39 * iVar11
                + (int)uVar9 * iVar12 + (uint)(uVar41 < uVar10));
      uVar20 = uVar19 >> (uVar24 & 0x3f);
      uVar19 = (uint)((int)uVar41 - (int)uVar10) >> (uVar24 & 0x3f) |
               uVar19 << (0x20 - uVar24 & 0x3f) | uVar19 >> (uVar30 & 0x3f);
    }
    else {
      uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                         CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
      puVar38 = (u128 *)(uVar44 >> 0x20);
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
      uVar39 = (longlong)(int)uVar44 * (longlong)(int)uVar19;
      uVar9 = uVar16 - uVar39;
      uVar10 = uVar10 - (((uVar44 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                         (longlong)(int)uVar44 * (longlong)(int)uVar20 +
                         (longlong)(int)puVar38 * (longlong)(int)uVar19 +
                        (ulonglong)(uVar16 < uVar39));
      if ((in_r9 & 0xffffffff) == 0) {
        lVar18 = LZCOUNT(uVar19) + 0x20;
      }
      else {
        lVar18 = LZCOUNT(uVar20);
      }
      uVar24 = (uint)lVar18;
      uVar30 = uVar24 - 0x20;
      if (lVar18 != 0) {
        uVar22 = 0x20 - uVar24;
        uVar32 = (uint)uVar9;
        uVar29 = -uVar24 & 0x3f;
        in_r9 = (ulonglong)
                (uVar20 << (uVar24 & 0x3f) | uVar19 >> (uVar22 & 0x3f) | uVar19 << (uVar30 & 0x3f));
        uVar40 = (ulonglong)
                 ((int)b_ << (uVar24 & 0x3f) | (uint)maybe_rem >> (uVar22 & 0x3f) |
                 (int)maybe_rem << (uVar30 & 0x3f));
        in_r10 = (ulonglong)(uVar19 << (uVar24 & 0x3f));
        uVar10 = (ulonglong)
                 ((int)uVar10 << (uVar24 & 0x3f) | uVar32 >> (uVar22 & 0x3f) |
                  uVar32 << (uVar30 & 0x3f) | (uint)b_ >> uVar29);
        uVar9 = (ulonglong)
                (uVar32 << (uVar24 & 0x3f) |
                (uint)maybe_rem >> uVar29 | (int)b_ << (0x20 - uVar29 & 0x3f) |
                (uint)b_ >> (uVar29 - 0x20 & 0x3f));
        uVar41 = (ulonglong)(uint)((int)maybe_rem << (uVar24 & 0x3f));
      }
      uVar39 = uVar10;
      uVar16 = uVar9;
      uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                         CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
      iVar12 = (int)(uVar44 >> 0x20);
      uVar39 = CONCAT44((int)(uVar39 >> 0x20),iVar12);
      uVar16 = CONCAT44((int)(uVar16 >> 0x20),(int)uVar44);
      iVar11 = (int)in_r9;
      uVar36 = (longlong)(int)uVar44 * (longlong)iVar11;
      uVar14 = uVar9 - uVar36;
      uVar10 = uVar10 - (((uVar44 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20) +
                         (longlong)iVar12 * (longlong)iVar11 + (ulonglong)(uVar9 < uVar36));
      do {
        bVar42 = true;
        iVar12 = (int)in_r10;
        if ((uVar16 & 0xffffffff) < 0x100000000) {
          bVar42 = false;
          lVar18 = -(ulonglong)(uVar39 == 0) - (uVar39 - 1);
          if ((uVar39 & 0xffffffff) != 0) goto LAB_00081298;
LAB_00081278:
          if (!bVar42) {
LAB_000812a4:
            uVar36 = ((uVar16 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                     (longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffff;
            bVar42 = true;
            bVar43 = true;
            if ((uVar14 & 0xffffffff) < uVar36) {
              bVar43 = false;
              if ((uVar40 & 0xffffffff) < ((longlong)(int)uVar16 * (longlong)iVar12 & 0xffffffffU))
              goto LAB_000812ec;
            }
            else if ((uVar40 & 0xffffffff) <
                     ((longlong)(int)uVar16 * (longlong)iVar12 & 0xffffffffU)) {
LAB_000812ec:
              bVar42 = false;
            }
            if (uVar36 == (uVar14 & 0xffffffff)) {
              if (bVar42) break;
            }
            else if (bVar43) break;
          }
        }
        else {
          lVar18 = -(ulonglong)(uVar39 == 0) - (uVar39 - 1);
          if ((uVar39 & 0xffffffff) == 0) goto LAB_00081278;
LAB_00081298:
          if ((uVar39 + lVar18 & 0xffffffff) == 0) goto LAB_000812a4;
        }
        bVar42 = uVar16 != 0;
        uVar16 = uVar16 - 1;
        uVar39 = (uVar39 - 1) + (ulonglong)bVar42;
        bVar42 = CARRY8(uVar14,in_r9);
        uVar14 = uVar14 + in_r9;
        uVar10 = uVar10 + bVar42;
        bVar42 = (uVar14 & 0xffffffff) < 0x100000000;
        if (bVar42) {
          lVar18 = -(ulonglong)(uVar10 == 0) - (uVar10 - 1);
        }
        else {
          lVar18 = -(ulonglong)(uVar10 == 0) - (uVar10 - 1);
        }
        uVar36 = (ulonglong)!bVar42;
        if ((uVar10 & 0xffffffff) != 0) {
          uVar36 = uVar10 + lVar18;
        }
      } while ((uVar36 & 0xffffffff) == 0);
      uVar10 = (longlong)(int)uVar16 * (longlong)iVar12;
      uVar36 = uVar40 - uVar10;
      lVar34 = uVar9 - (((uVar16 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                        (longlong)(int)uVar16 * (longlong)iVar11 +
                        (longlong)(int)uVar39 * (longlong)iVar12 + (ulonglong)(uVar40 < uVar10));
      lVar18 = lVar34;
      uVar39 = uVar36;
      uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                         CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
      iVar13 = (int)(uVar44 >> 0x20);
      uVar9 = CONCAT44((int)((ulonglong)lVar18 >> 0x20),iVar13);
      uVar39 = CONCAT44((int)(uVar39 >> 0x20),(int)uVar44);
      uVar10 = (longlong)(int)uVar44 * (longlong)iVar11;
      uVar16 = uVar36 - uVar10;
      uVar10 = lVar34 - (((uVar44 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20) +
                         (longlong)iVar13 * (longlong)iVar11 + (ulonglong)(uVar36 < uVar10));
      do {
        bVar42 = true;
        if ((uVar39 & 0xffffffff) < 0x100000000) {
          bVar42 = false;
          lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
          if ((uVar9 & 0xffffffff) != 0) goto LAB_000813e0;
LAB_000813c0:
          if (!bVar42) {
LAB_000813ec:
            uVar40 = ((uVar39 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
                     (longlong)(int)uVar9 * (longlong)iVar12 & 0xffffffff;
            bVar42 = true;
            bVar43 = true;
            if ((uVar16 & 0xffffffff) < uVar40) {
              bVar43 = false;
              if ((uVar41 & 0xffffffff) < ((longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffffU))
              goto LAB_00081434;
            }
            else if ((uVar41 & 0xffffffff) <
                     ((longlong)(int)uVar39 * (longlong)iVar12 & 0xffffffffU)) {
LAB_00081434:
              bVar42 = false;
            }
            if (uVar40 == (uVar16 & 0xffffffff)) {
              if (bVar42) break;
            }
            else if (bVar43) break;
          }
        }
        else {
          lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
          if ((uVar9 & 0xffffffff) == 0) goto LAB_000813c0;
LAB_000813e0:
          if ((uVar9 + lVar18 & 0xffffffff) == 0) goto LAB_000813ec;
        }
        bVar42 = uVar39 != 0;
        uVar39 = uVar39 - 1;
        uVar9 = (uVar9 - 1) + (ulonglong)bVar42;
        bVar42 = CARRY8(uVar16,in_r9);
        uVar16 = uVar16 + in_r9;
        uVar10 = uVar10 + bVar42;
        bVar42 = (uVar16 & 0xffffffff) < 0x100000000;
        if ((uVar10 & 0xffffffff) != 0) {
          bVar42 = (int)uVar10 == 0;
        }
      } while (bVar42);
      uVar10 = (longlong)(int)uVar39 * (longlong)iVar12;
      uVar20 = (int)uVar36 -
               ((int)((uVar39 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) + (int)uVar39 * iVar11
                + (int)uVar9 * iVar12 + (uint)(uVar41 < uVar10));
      uVar19 = (uint)((int)uVar41 - (int)uVar10) >> (uVar24 & 0x3f) |
               uVar20 << (0x20 - uVar24 & 0x3f) | uVar20 >> (uVar30 & 0x3f);
      uVar20 = uVar20 >> (uVar24 & 0x3f);
    }
    if (in_stack_00000008 != (int *)0x0) {
      in_stack_00000008[2] = uVar20;
      in_stack_00000008[1] = 0;
      *in_stack_00000008 = 0;
      in_stack_00000008[3] = uVar19;
    }
    return puVar38;
  }
  uVar24 = (uint)in_r8;
  iVar12 = (int)in_r7;
  if ((in_r7 & 0xffffffff) == 0) {
    lVar18 = LZCOUNT(uVar24) + 0x20;
    uVar30 = (uint)lVar18;
  }
  else {
    lVar18 = LZCOUNT(iVar12);
    uVar30 = (uint)lVar18;
  }
  if (lVar18 == 0) {
    if (in_stack_00000008 != (int *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg21(r21)] */
      in_stack_00000008[3] = (int)maybe_rem - uVar19;
      bVar42 = uVar40 - in_r9 < (ulonglong)(uVar41 < in_r10);
      in_stack_00000008[2] = (int)b_ - (uVar20 + (uVar41 < in_r10));
      in_stack_00000008[1] = (int)a_ - (uVar24 + (uVar40 < in_r9 || bVar42));
      *in_stack_00000008 =
           (int)__return_storage_ptr__ -
           (iVar12 + (uint)(uVar16 < in_r8 || uVar16 - in_r8 < (ulonglong)(uVar40 < in_r9 || bVar42)
                           ));
    }
    return (u128 *)0x0;
  }
  uVar32 = -uVar30 & 0x3f;
  uVar31 = 0x20 - uVar32;
  uVar28 = uVar32 - 0x20;
  uVar22 = uVar20 >> uVar32 |
           iVar12 << (uVar30 & 0x3f) | uVar24 >> (0x20 - uVar30 & 0x3f) |
           uVar24 << (uVar30 - 0x20 & 0x3f);
  uVar39 = (ulonglong)uVar22;
  uVar29 = uVar19 >> uVar32 | uVar20 << (uVar31 & 0x3f) | uVar20 >> (uVar28 & 0x3f) |
           uVar24 << (uVar30 & 0x3f);
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
  if (uVar39 == 0) {
    lVar18 = LZCOUNT(uVar29) + 0x20;
  }
  else {
    lVar18 = LZCOUNT(uVar22);
  }
  uVar4 = (uint)a_ >> uVar32 | (int)__return_storage_ptr__ << (uVar31 & 0x3f) |
          (uint)__return_storage_ptr__ >> (uVar28 & 0x3f);
  uVar1 = (uint)__return_storage_ptr__ >> uVar32;
  uVar5 = (uint)b_ >> uVar32 |
          (int)__return_storage_ptr__ << (uVar30 & 0x3f) | (uint)a_ >> (0x20 - uVar30 & 0x3f) |
          (int)a_ << (uVar30 - 0x20 & 0x3f);
  uVar30 = (uint)maybe_rem >> uVar32 | (int)b_ << (uVar31 & 0x3f) | (uint)b_ >> (uVar28 & 0x3f) |
           (int)a_ << (uVar30 & 0x3f);
  if (lVar18 != 0) {
    uVar7 = (uint)lVar18;
    uVar17 = 0x20 - uVar7;
    uVar21 = uVar7 - 0x20;
    uVar31 = -uVar7 & 0x3f;
    uVar39 = (ulonglong)
             (uVar22 << (uVar7 & 0x3f) | uVar29 >> (uVar17 & 0x3f) | uVar29 << (uVar21 & 0x3f));
    uVar22 = uVar5 << (0x20 - uVar31 & 0x3f);
    uVar32 = uVar5 >> uVar31;
    uVar28 = uVar5 >> (uVar31 - 0x20 & 0x3f);
    uVar29 = uVar29 << (uVar7 & 0x3f);
    uVar5 = uVar5 << (uVar7 & 0x3f) | uVar30 >> (uVar17 & 0x3f) | uVar30 << (uVar21 & 0x3f);
    uVar1 = uVar32 | uVar1 << (uVar7 & 0x3f) | uVar4 >> (uVar17 & 0x3f) | uVar4 << (uVar21 & 0x3f);
    uVar4 = uVar30 >> uVar31 | uVar22 | uVar28 | uVar4 << (uVar7 & 0x3f);
    uVar30 = uVar30 << (uVar7 & 0x3f);
  }
  uVar33 = (ulonglong)uVar4;
  uVar26 = (ulonglong)uVar5;
  uVar9 = (ulonglong)uVar1;
  uVar36 = uVar33;
  uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                     CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
  iVar11 = (int)(uVar44 >> 0x20);
  uVar9 = CONCAT44((int)(uVar9 >> 0x20),iVar11);
  uVar36 = CONCAT44((int)(uVar36 >> 0x20),(int)uVar44);
  iVar13 = (int)uVar39;
  uVar14 = (longlong)(int)uVar44 * (longlong)iVar13;
  uVar15 = uVar33 - uVar14;
  uVar14 = (ulonglong)uVar1 -
           (((uVar44 & 0xffffffff) * uVar39 >> 0x20) + (longlong)iVar11 * (longlong)iVar13 +
           (ulonglong)(uVar33 < uVar14));
  do {
    bVar42 = true;
    if ((uVar36 & 0xffffffff) < 0x100000000) {
      bVar42 = false;
      lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
      if ((uVar9 & 0xffffffff) != 0) goto LAB_00080978;
LAB_00080958:
      if (!bVar42) {
LAB_00080984:
        uVar23 = ((uVar36 & 0xffffffff) * (ulonglong)uVar29 >> 0x20) +
                 (longlong)(int)uVar9 * (longlong)(int)uVar29 & 0xffffffff;
        bVar42 = (uVar15 & 0xffffffff) < uVar23;
        if (bVar42) {
          uVar25 = (longlong)(int)uVar36 * (longlong)(int)uVar29;
        }
        else {
          uVar25 = (longlong)(int)uVar36 * (longlong)(int)uVar29;
        }
        if (uVar23 == (uVar15 & 0xffffffff)) {
          bVar42 = uVar26 < (uVar25 & 0xffffffff);
        }
        if (!bVar42) break;
      }
    }
    else {
      lVar18 = -(ulonglong)(uVar9 == 0) - (uVar9 - 1);
      if ((uVar9 & 0xffffffff) == 0) goto LAB_00080958;
LAB_00080978:
      if ((uVar9 + lVar18 & 0xffffffff) == 0) goto LAB_00080984;
    }
    bVar42 = uVar36 != 0;
    uVar36 = uVar36 - 1;
    uVar9 = (uVar9 - 1) + (ulonglong)bVar42;
    bVar42 = CARRY8(uVar15,uVar39);
    uVar15 = uVar15 + uVar39;
    uVar14 = uVar14 + bVar42;
    bVar42 = (uVar15 & 0xffffffff) < 0x100000000;
    if (bVar42) {
      lVar18 = -(ulonglong)(uVar14 == 0) - (uVar14 - 1);
    }
    else {
      lVar18 = -(ulonglong)(uVar14 == 0) - (uVar14 - 1);
    }
    uVar23 = (ulonglong)!bVar42;
    if ((uVar14 & 0xffffffff) != 0) {
      uVar23 = uVar14 + lVar18;
    }
  } while ((uVar23 & 0xffffffff) == 0);
  uVar14 = (longlong)(int)uVar36 * (longlong)(int)uVar29;
  uVar23 = uVar26 - uVar14;
  lVar34 = uVar33 - (((uVar36 & 0xffffffff) * (ulonglong)uVar29 >> 0x20) +
                     (longlong)(int)uVar36 * (longlong)iVar13 +
                     (longlong)(int)uVar9 * (longlong)(int)uVar29 + (ulonglong)(uVar26 < uVar14));
  lVar18 = lVar34;
  uVar9 = uVar23;
  uVar44 = __udivdi3(CONCAT44(in_stack_ffffff38,in_stack_ffffff3c),
                     CONCAT44(in_stack_ffffff40,in_stack_ffffff44));
  iVar11 = (int)(uVar44 >> 0x20);
  uVar14 = CONCAT44((int)((ulonglong)lVar18 >> 0x20),iVar11);
  uVar9 = CONCAT44((int)(uVar9 >> 0x20),(int)uVar44);
  uVar15 = (longlong)(int)uVar44 * (longlong)iVar13;
  uVar26 = uVar23 - uVar15;
  uVar15 = lVar34 - (((uVar44 & 0xffffffff) * uVar39 >> 0x20) + (longlong)iVar11 * (longlong)iVar13
                    + (ulonglong)(uVar23 < uVar15));
  do {
    bVar42 = true;
    if ((uVar9 & 0xffffffff) < 0x100000000) {
      bVar42 = false;
      lVar18 = -(ulonglong)(uVar14 == 0) - (uVar14 - 1);
      if ((uVar14 & 0xffffffff) != 0) goto LAB_00080ad4;
LAB_00080ab4:
      if (!bVar42) {
LAB_00080ae0:
        uVar33 = ((uVar9 & 0xffffffff) * (ulonglong)uVar29 >> 0x20) +
                 (longlong)(int)uVar14 * (longlong)(int)uVar29 & 0xffffffff;
        bVar42 = (uVar26 & 0xffffffff) < uVar33;
        if (uVar33 == (uVar26 & 0xffffffff)) {
          bVar42 = uVar30 < (int)uVar9 * uVar29;
        }
        if (!bVar42) break;
      }
    }
    else {
      lVar18 = -(ulonglong)(uVar14 == 0) - (uVar14 - 1);
      if ((uVar14 & 0xffffffff) == 0) goto LAB_00080ab4;
LAB_00080ad4:
      if ((uVar14 + lVar18 & 0xffffffff) == 0) goto LAB_00080ae0;
    }
    bVar42 = uVar9 != 0;
    uVar9 = uVar9 - 1;
    uVar14 = (uVar14 - 1) + (ulonglong)bVar42;
    bVar42 = CARRY8(uVar26,uVar39);
    uVar26 = uVar26 + uVar39;
    uVar15 = uVar15 + bVar42;
    bVar42 = (uVar26 & 0xffffffff) < 0x100000000;
    if ((uVar15 & 0xffffffff) != 0) {
      bVar42 = (int)uVar15 == 0;
    }
  } while (bVar42);
  uVar39 = (in_r10 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20;
  uVar14 = uVar14 + uVar36;
  iVar13 = (int)uVar9;
  uVar36 = (longlong)(int)uVar20 * (longlong)iVar13 + uVar39;
  uVar33 = ((in_r9 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar20 * (longlong)iVar13,uVar39);
  iVar11 = (int)uVar14;
  uVar26 = (longlong)(int)uVar19 * (longlong)iVar11 + uVar36;
  uVar36 = ((in_r10 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar19 * (longlong)iVar11,uVar36);
  uVar23 = uVar33 + uVar36;
  uVar39 = (in_r8 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20;
  uVar15 = (longlong)(int)uVar19 * (longlong)iVar13;
  uVar27 = (ulonglong)
           ((int)((in_r9 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) +
            (uint)CARRY8(uVar33,uVar36) +
           (uint)CARRY8((longlong)(int)uVar20 * (longlong)iVar11,uVar23));
  uVar33 = (longlong)iVar12 * (longlong)iVar13 + uVar39;
  uVar36 = (ulonglong)(uint)((int)((longlong)(int)uVar20 * (longlong)iVar11) + (int)uVar23);
  uVar9 = ((in_r7 & 0xffffffff) * (uVar9 & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)iVar12 * (longlong)iVar13,uVar39);
  uVar35 = (longlong)(int)uVar24 * (longlong)iVar11 + uVar33;
  uVar33 = ((in_r8 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar24 * (longlong)iVar11,uVar33);
  uVar23 = uVar9 + uVar33;
  uVar37 = (longlong)(int)uVar24 * (longlong)iVar13;
  uVar25 = uVar37 + uVar36;
  uVar39 = (ulonglong)CARRY8(uVar37,uVar36);
  uVar36 = uVar35 + uVar27 + (ulonglong)CARRY8(uVar37,uVar36);
  uVar39 = -(ulonglong)(CARRY8(uVar27,uVar39) || CARRY8(uVar35,uVar27 + uVar39));
  if ((uint)((int)((longlong)iVar12 * (longlong)iVar11) + (int)uVar23) == uVar39 &&
      (int)((in_r7 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) + (uint)CARRY8(uVar9,uVar33) +
      (uint)CARRY8((longlong)iVar12 * (longlong)iVar11,uVar23) == uVar39) {
    uVar9 = ZEXT48(__return_storage_ptr__);
    uVar39 = uVar36 & 0xffffffff;
    bVar42 = true;
    bVar43 = true;
    if (uVar9 < uVar39) {
      if (ZEXT48(a_) < (uVar25 & 0xffffffff)) goto LAB_00080cb0;
LAB_00080d3c:
      bVar42 = false;
      if (uVar39 != uVar9) goto LAB_00080d44;
LAB_00080cb4:
      if (bVar42) goto LAB_00080d84;
    }
    else {
      bVar43 = false;
      if ((uVar25 & 0xffffffff) <= ZEXT48(a_)) goto LAB_00080d3c;
LAB_00080cb0:
      if (uVar39 == uVar9) goto LAB_00080cb4;
LAB_00080d44:
      if (bVar43) goto LAB_00080d84;
    }
    if (uVar25 != uVar16 || uVar36 != uVar10) goto LAB_00080db4;
    bVar42 = ZEXT48(b_) < (uVar26 & 0xffffffff);
    if ((uVar26 & 0xffffffff) == ZEXT48(b_)) {
      bVar42 = maybe_rem < (__u128)uVar15;
    }
    if (!bVar42) goto LAB_00080db4;
  }
LAB_00080d84:
                    /* Unresolved local var: struct_{_u64,_u1_} sub_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} sub_mid2@[???] */
  bVar43 = uVar15 < in_r10;
  uVar15 = uVar15 - in_r10;
  bVar42 = in_r9 <= uVar26;
  uVar39 = uVar26 - in_r9;
  uVar26 = uVar26 - (in_r9 + bVar43);
  uVar39 = -((ulonglong)(bVar42 && bVar43 <= uVar39) ^ 1);
  bVar42 = CARRY8(uVar39 - in_r8,uVar25);
  uVar25 = (uVar39 - in_r8) + uVar25;
  uVar36 = (uVar39 - (in_r7 + (uVar39 < in_r8))) + uVar36 + (ulonglong)bVar42;
LAB_00080db4:
  if (in_stack_00000008 != (int *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg21(r21)]
                       Unresolved local var: struct_{_u64,_u1_} rem_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi2@[???] */
    uVar39 = (ulonglong)(uVar26 <= uVar40 && (ulonglong)(uVar41 < uVar15) <= uVar40 - uVar26) ^ 1;
    *in_stack_00000008 =
         (int)__return_storage_ptr__ +
         (-(uint)(uVar16 - uVar25 < uVar39) - ((int)uVar36 + (uint)(uVar16 < uVar25)));
    in_stack_00000008[3] = (int)maybe_rem - (int)uVar15;
    in_stack_00000008[1] = (int)(uVar16 - uVar25) - (int)uVar39;
    in_stack_00000008[2] = (int)b_ - ((int)uVar26 + (uint)(uVar41 < uVar15));
  }
  return (u128 *)0x0;
}

