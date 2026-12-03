
u128 * udivmod__func_189(u128 *__return_storage_ptr__,u128 a_,u128 b_,__u128 maybe_rem)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  u128 *puVar5;
  u128 *puVar6;
  int iVar7;
  uint uVar8;
  uint extraout_r0;
  u128 *extraout_r0_00;
  uint extraout_r0_01;
  uint extraout_r0_02;
  u128 *extraout_r0_03;
  uint extraout_r0_04;
  u128 *extraout_r0_05;
  uint in_r1;
  uint uVar9;
  int extraout_r1;
  int extraout_r1_00;
  int iVar10;
  int extraout_r1_01;
  int extraout_r1_02;
  int extraout_r1_03;
  int extraout_r1_04;
  int extraout_r1_05;
  int iVar11;
  uint uVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  u128 *puVar21;
  uint uVar22;
  bool bVar23;
  bool bVar24;
  uint local_3c;
  uint local_30;
  u128 *local_2c;
  u128 *local_28;
  
                    /* Unresolved local var: u64[2] q@[???]
                       Unresolved local var: u64[2] b@[???]
                       Unresolved local var: u64[2] a@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u6 sr@[???]
                       Unresolved local var: u64 a2@[???]
                       Unresolved local var: u64 a1@[???]
                       Unresolved local var: u64 bn_hi@[???]
                       Unresolved local var: u64[2] r@[???]
                       Unresolved local var: u64 q_hat@[???]
                       Unresolved local var: u128 prod_lo@[???]
                       Unresolved local var: u128 prod_hi@[???]
                       Unresolved local var: u64[2] prod_lo_parts@[???]
                       Unresolved local var: struct_{_u64,_u1_} mid_add@[???]
                       Unresolved local var: u64 p_mid@[???]
                       Unresolved local var: u64 p_lo@[???]
                       Unresolved local var: u64[2] prod_hi_parts@[???] */
  local_28 = SUB164((undefined1  [16])a_ >> 0x40,0);
  uVar12 = SUB164((undefined1  [16])a_ >> 0x60,0);
  if (b_._4_4_ < a_._4_4_ ||
      a_._4_4_ - b_._4_4_ <
      (uint)((u128 *)b_ < (u128 *)a_ ||
            (uint)((int)(u128 *)a_ - (int)(u128 *)b_) <
            (uint)(uVar12 < in_r1 || in_r1 - uVar12 < (uint)(local_28 <= __return_storage_ptr__))))
  {
    if ((u128 *)b_ == (u128 *)0x0 && b_._4_4_ == 0) {
      if (uVar12 < a_._4_4_ || a_._4_4_ - uVar12 < (uint)(local_28 <= (u128 *)a_)) {
        __aeabi_uldivmod();
        puVar6 = (u128 *)(ZEXT48(local_28) * (ulonglong)extraout_r0_01);
        uVar9 = (int)(u128 *)a_ - (int)puVar6;
        uVar15 = a_._4_4_ -
                 (extraout_r1_01 * (int)local_28 +
                  extraout_r0_01 * uVar12 +
                  (int)(ZEXT48(local_28) * (ulonglong)extraout_r0_01 >> 0x20) +
                 (uint)((u128 *)a_ < puVar6));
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
        iVar7 = LZCOUNT(local_28) + 0x20;
        if (uVar12 != 0) {
          iVar7 = LZCOUNT(uVar12);
        }
        local_30 = in_r1;
        local_2c = __return_storage_ptr__;
        if (iVar7 != 0) {
          uVar18 = -iVar7 & 0x3f;
          uVar17 = 0x20 - iVar7;
          uVar19 = (uint)__return_storage_ptr__ >> uVar18 | in_r1 << (0x20 - uVar18 & 0xff);
          uVar16 = uVar18 - 0x20;
          uVar18 = in_r1 >> uVar18;
          if (-1 < (int)uVar16) {
            uVar19 = in_r1 >> (uVar16 & 0xff);
          }
          if (-1 < (int)uVar16) {
            uVar18 = 0;
          }
          uVar16 = iVar7 - 0x20;
          bVar23 = -1 < (int)uVar16;
          uVar15 = uVar9 >> (uVar17 & 0xff) | uVar15 << iVar7;
          if (bVar23) {
            uVar15 = uVar9 << (uVar16 & 0xff);
          }
          uVar15 = uVar15 | uVar18;
          uVar9 = uVar9 << iVar7;
          if (bVar23) {
            uVar9 = 0;
          }
          uVar9 = uVar9 | uVar19;
          local_30 = (uint)__return_storage_ptr__ >> (uVar17 & 0xff) | in_r1 << iVar7;
          uVar12 = (uint)local_28 >> (uVar17 & 0xff) | uVar12 << iVar7;
          if (bVar23) {
            local_30 = (int)__return_storage_ptr__ << (uVar16 & 0xff);
          }
          local_2c = (u128 *)((int)__return_storage_ptr__ << iVar7);
          if (bVar23) {
            uVar12 = (int)local_28 << (uVar16 & 0xff);
          }
          local_28 = (u128 *)((int)local_28 << iVar7);
          if (bVar23) {
            local_2c = (u128 *)0x0;
            local_28 = (u128 *)0x0;
          }
        }
        __aeabi_uldivmod();
        uVar18 = (uint)((ulonglong)uVar12 * (ulonglong)extraout_r0_02);
        uVar19 = uVar9 - uVar18;
        iVar11 = uVar15 - (extraout_r1_02 * uVar12 +
                           (int)((ulonglong)uVar12 * (ulonglong)extraout_r0_02 >> 0x20) +
                          (uint)(uVar9 < uVar18));
        iVar10 = extraout_r1_02;
        uVar15 = extraout_r0_02;
        do {
          if ((iVar10 == 0) &&
             (uVar18 = (uint)(ZEXT48(local_28) * (ulonglong)uVar15 >> 0x20), iVar14 = 0,
             uVar18 < uVar19 ||
             uVar19 - uVar18 < (uint)((uint)(ZEXT48(local_28) * (ulonglong)uVar15) <= local_30)))
          break;
          bVar23 = uVar15 == 0;
          uVar15 = uVar15 - 1;
          iVar10 = iVar10 - (uint)bVar23;
          bVar23 = CARRY4(uVar19,uVar12);
          uVar19 = uVar19 + uVar12;
          iVar13 = iVar11 + (uint)bVar23;
          iVar11 = 0;
          iVar14 = iVar10;
        } while (iVar13 == 0);
        uVar19 = (uint)(ZEXT48(local_28) * (ulonglong)uVar15);
        uVar18 = local_30 - uVar19;
        __aeabi_uldivmod();
        uVar16 = (uint)((ulonglong)uVar12 * ZEXT48(extraout_r0_03));
        uVar17 = uVar18 - uVar16;
        iVar11 = (uVar9 - (iVar14 * (int)local_28 +
                           uVar15 * uVar12 + (int)(ZEXT48(local_28) * (ulonglong)uVar15 >> 0x20) +
                          (uint)(local_30 < uVar19))) -
                 (extraout_r1_03 * uVar12 +
                  (int)((ulonglong)uVar12 * ZEXT48(extraout_r0_03) >> 0x20) +
                 (uint)(uVar18 < uVar16));
        puVar6 = extraout_r0_03;
        iVar10 = extraout_r1_03;
        do {
          if ((iVar10 == 0) &&
             (uVar15 = (uint)(ZEXT48(local_28) * ZEXT48(puVar6) >> 0x20), iVar14 = 0,
             uVar15 < uVar17 ||
             uVar17 - uVar15 < (uint)((u128 *)(ZEXT48(local_28) * ZEXT48(puVar6)) <= local_2c)))
          break;
          bVar23 = puVar6 == (u128 *)0x0;
          puVar6 = (u128 *)((int)puVar6 + -1);
          iVar10 = iVar10 - (uint)bVar23;
          bVar23 = CARRY4(uVar17,uVar12);
          uVar17 = uVar17 + uVar12;
          iVar13 = iVar11 + (uint)bVar23;
          iVar11 = 0;
          iVar14 = iVar10;
        } while (iVar13 == 0);
        puVar21 = (u128 *)(ZEXT48(local_28) * ZEXT48(puVar6));
        uVar18 = uVar18 - (iVar14 * (int)local_28 +
                           (int)puVar6 * uVar12 + (int)(ZEXT48(local_28) * ZEXT48(puVar6) >> 0x20) +
                          (uint)(local_2c < puVar21));
        uVar12 = (uint)((int)local_2c - (int)puVar21) >> iVar7 | uVar18 << (0x20U - iVar7 & 0xff);
        uVar15 = iVar7 - 0x20;
        if (-1 < (int)uVar15) {
          uVar12 = uVar18 >> (uVar15 & 0xff);
        }
        uVar18 = uVar18 >> iVar7;
        if (-1 < (int)uVar15) {
          uVar18 = 0;
        }
      }
      else {
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
        iVar7 = LZCOUNT(local_28) + 0x20;
        if (uVar12 != 0) {
          iVar7 = LZCOUNT(uVar12);
        }
        if (iVar7 != 0) {
          uVar15 = -iVar7 & 0x3f;
          uVar9 = (uint)__return_storage_ptr__ >> uVar15 | in_r1 << (0x20 - uVar15 & 0xff);
          uVar18 = uVar15 - 0x20;
          uVar15 = in_r1 >> uVar15;
          if (-1 < (int)uVar18) {
            uVar9 = in_r1 >> (uVar18 & 0xff);
          }
          uVar19 = 0x20 - iVar7;
          if (-1 < (int)uVar18) {
            uVar15 = 0;
          }
          uVar18 = (uint)(u128 *)a_ >> (uVar19 & 0xff) | a_._4_4_ << iVar7;
          uVar16 = iVar7 - 0x20;
          bVar23 = -1 < (int)uVar16;
          if (bVar23) {
            uVar18 = (int)(u128 *)a_ << (uVar16 & 0xff);
          }
          a_._4_4_ = uVar15 | uVar18;
          uVar15 = (int)(u128 *)a_ << iVar7;
          if (bVar23) {
            uVar15 = 0;
          }
          a_._0_4_ = (u128 *)(uVar9 | uVar15);
          in_r1 = (uint)__return_storage_ptr__ >> (uVar19 & 0xff) | in_r1 << iVar7;
          uVar12 = (uint)local_28 >> (uVar19 & 0xff) | uVar12 << iVar7;
          if (bVar23) {
            in_r1 = (int)__return_storage_ptr__ << (uVar16 & 0xff);
          }
          __return_storage_ptr__ = (u128 *)((int)__return_storage_ptr__ << iVar7);
          if (bVar23) {
            uVar12 = (int)local_28 << (uVar16 & 0xff);
          }
          local_28 = (u128 *)((int)local_28 << iVar7);
          if (bVar23) {
            __return_storage_ptr__ = (u128 *)0x0;
            local_28 = (u128 *)0x0;
          }
        }
        __aeabi_uldivmod();
        puVar6 = (u128 *)((ulonglong)uVar12 * (ulonglong)extraout_r0);
        uVar9 = (int)(u128 *)a_ - (int)puVar6;
        iVar11 = a_._4_4_ -
                 (extraout_r1 * uVar12 + (int)((ulonglong)uVar12 * (ulonglong)extraout_r0 >> 0x20) +
                 (uint)((u128 *)a_ < puVar6));
        iVar10 = extraout_r1;
        uVar15 = extraout_r0;
        do {
          if ((iVar10 == 0) &&
             (uVar18 = (uint)(ZEXT48(local_28) * (ulonglong)uVar15 >> 0x20), iVar14 = 0,
             uVar18 < uVar9 ||
             uVar9 - uVar18 < (uint)((uint)(ZEXT48(local_28) * (ulonglong)uVar15) <= in_r1))) break;
          bVar23 = uVar15 == 0;
          uVar15 = uVar15 - 1;
          iVar10 = iVar10 - (uint)bVar23;
          bVar23 = CARRY4(uVar9,uVar12);
          uVar9 = uVar9 + uVar12;
          iVar13 = iVar11 + (uint)bVar23;
          iVar11 = 0;
          iVar14 = iVar10;
        } while (iVar13 == 0);
        uVar9 = (uint)(ZEXT48(local_28) * (ulonglong)uVar15);
        uVar16 = in_r1 - uVar9;
        __aeabi_uldivmod();
        uVar18 = (uint)((ulonglong)uVar12 * ZEXT48(extraout_r0_00));
        uVar19 = uVar16 - uVar18;
        iVar11 = (int)(u128 *)a_ +
                 (-(extraout_r1_00 * uVar12 +
                    (int)((ulonglong)uVar12 * ZEXT48(extraout_r0_00) >> 0x20) +
                   (uint)(uVar16 < uVar18)) -
                 (iVar14 * (int)local_28 +
                  uVar15 * uVar12 + (int)(ZEXT48(local_28) * (ulonglong)uVar15 >> 0x20) +
                 (uint)(in_r1 < uVar9)));
        puVar6 = extraout_r0_00;
        iVar10 = extraout_r1_00;
        do {
          if ((iVar10 == 0) &&
             (uVar15 = (uint)(ZEXT48(local_28) * ZEXT48(puVar6) >> 0x20), iVar14 = 0,
             uVar15 < uVar19 ||
             uVar19 - uVar15 <
             (uint)((u128 *)(ZEXT48(local_28) * ZEXT48(puVar6)) <= __return_storage_ptr__))) break;
          bVar23 = puVar6 == (u128 *)0x0;
          puVar6 = (u128 *)((int)puVar6 + -1);
          iVar10 = iVar10 - (uint)bVar23;
          bVar23 = CARRY4(uVar19,uVar12);
          uVar19 = uVar19 + uVar12;
          iVar13 = iVar11 + (uint)bVar23;
          iVar11 = 0;
          iVar14 = iVar10;
        } while (iVar13 == 0);
        puVar21 = (u128 *)(ZEXT48(local_28) * ZEXT48(puVar6));
        uVar16 = uVar16 - (iVar14 * (int)local_28 +
                           (int)puVar6 * uVar12 + (int)(ZEXT48(local_28) * ZEXT48(puVar6) >> 0x20) +
                          (uint)(__return_storage_ptr__ < puVar21));
        uVar12 = (uint)((int)__return_storage_ptr__ - (int)puVar21) >> iVar7 |
                 uVar16 << (0x20U - iVar7 & 0xff);
        uVar18 = uVar16 >> iVar7;
        if (-1 < (int)(iVar7 - 0x20U)) {
          uVar12 = uVar16 >> (iVar7 - 0x20U & 0xff);
          uVar18 = 0;
        }
      }
      if (b_._8_4_ != (uint *)0x0) {
        *b_._8_4_ = uVar12;
        b_._8_4_[1] = uVar18;
        b_._8_4_[2] = 0;
        b_._8_4_[3] = 0;
        return puVar6;
      }
    }
    else {
      iVar7 = LZCOUNT((u128 *)b_) + 0x20;
      if (b_._4_4_ != 0) {
        iVar7 = LZCOUNT(b_._4_4_);
      }
      if (iVar7 == 0) {
        puVar6 = (u128 *)0x1;
        if (b_._8_4_ != (uint *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg8(r8)] */
          bVar23 = in_r1 - uVar12 < (uint)(local_28 <= __return_storage_ptr__);
          *b_._8_4_ = (int)__return_storage_ptr__ - (int)local_28;
          b_._8_4_[1] = in_r1 - (uVar12 + (local_28 > __return_storage_ptr__));
          b_._8_4_[2] = (int)(u128 *)a_ - ((int)(u128 *)b_ + (uint)(uVar12 >= in_r1 && !bVar23));
          b_._8_4_[3] = a_._4_4_ -
                        (b_._4_4_ +
                        ((u128 *)a_ <= (u128 *)b_ &&
                        (uint)(uVar12 < in_r1 || bVar23) <=
                        (uint)((int)(u128 *)a_ - (int)(u128 *)b_)));
        }
      }
      else {
        uVar9 = -iVar7 & 0x3f;
        uVar19 = 0x20 - uVar9;
        uVar18 = uVar9 - 0x20;
        bVar23 = -1 < (int)uVar18;
        uVar15 = (uint)(u128 *)a_ >> uVar9 | a_._4_4_ << (uVar19 & 0xff);
        local_3c = (uint)__return_storage_ptr__ >> uVar9 | in_r1 << (uVar19 & 0xff);
        if (bVar23) {
          uVar15 = a_._4_4_ >> (uVar18 & 0xff);
        }
        uVar16 = a_._4_4_ >> uVar9;
        if (bVar23) {
          uVar16 = 0;
          local_3c = in_r1 >> (uVar18 & 0xff);
        }
        uVar19 = (uint)local_28 >> uVar9 | uVar12 << (uVar19 & 0xff);
        if (bVar23) {
          uVar19 = uVar12 >> (uVar18 & 0xff);
        }
        uVar18 = uVar12 >> uVar9;
        uVar9 = in_r1 >> uVar9;
        if (bVar23) {
          uVar18 = 0;
          uVar9 = 0;
        }
        uVar20 = iVar7 - 0x20;
        bVar23 = -1 < (int)uVar20;
        uVar17 = (uint)(u128 *)a_ >> (0x20U - iVar7 & 0xff) | a_._4_4_ << iVar7;
        if (bVar23) {
          uVar17 = (int)(u128 *)a_ << (uVar20 & 0xff);
        }
        uVar9 = uVar9 | uVar17;
        uVar17 = (uint)(u128 *)b_ >> (0x20U - iVar7 & 0xff) | b_._4_4_ << iVar7;
        if (bVar23) {
          uVar17 = (int)(u128 *)b_ << (uVar20 & 0xff);
        }
        uVar18 = uVar18 | uVar17;
        uVar17 = (int)(u128 *)b_ << iVar7;
        uVar20 = (int)(u128 *)a_ << iVar7;
        if (bVar23) {
          uVar17 = 0;
        }
        uVar19 = uVar19 | uVar17;
                    /* Unresolved local var: u64 b@[???]
                       Unresolved local var: u64 un64@[???]
                       Unresolved local var: u64 un10@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: u64 un0@[???]
                       Unresolved local var: u64 vn0@[???]
                       Unresolved local var: u64 vn1@[???]
                       Unresolved local var: u64 un1@[???]
                       Unresolved local var: u64 q1@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: u64 un21@[???]
                       Unresolved local var: u64 q0@[???] */
        if (bVar23) {
          uVar20 = 0;
        }
        iVar7 = LZCOUNT(uVar19) + 0x20;
        if (uVar18 != 0) {
          iVar7 = LZCOUNT(uVar18);
        }
        local_3c = local_3c | uVar20;
        if (iVar7 != 0) {
          uVar22 = 0x20 - iVar7;
          uVar8 = -iVar7 & 0x3f;
          uVar20 = local_3c >> uVar8 | uVar9 << (0x20 - uVar8 & 0xff);
          uVar17 = uVar9 >> uVar8;
          if (-1 < (int)(uVar8 - 0x20)) {
            uVar20 = uVar9 >> (uVar8 - 0x20 & 0xff);
            uVar17 = 0;
          }
          uVar16 = uVar15 >> (uVar22 & 0xff) | uVar16 << iVar7;
          uVar8 = iVar7 - 0x20;
          bVar23 = -1 < (int)uVar8;
          if (bVar23) {
            uVar16 = uVar15 << (uVar8 & 0xff);
          }
          uVar16 = uVar17 | uVar16;
          uVar15 = uVar15 << iVar7;
          if (bVar23) {
            uVar15 = 0;
          }
          uVar15 = uVar20 | uVar15;
          uVar9 = local_3c >> (uVar22 & 0xff) | uVar9 << iVar7;
          uVar18 = uVar19 >> (uVar22 & 0xff) | uVar18 << iVar7;
          if (bVar23) {
            uVar9 = local_3c << (uVar8 & 0xff);
          }
          local_3c = local_3c << iVar7;
          if (bVar23) {
            uVar18 = uVar19 << (uVar8 & 0xff);
          }
          uVar19 = uVar19 << iVar7;
          if (bVar23) {
            local_3c = 0;
            uVar19 = 0;
          }
        }
        __aeabi_uldivmod();
        uVar17 = (uint)((ulonglong)uVar18 * (ulonglong)extraout_r0_04);
        uVar20 = uVar15 - uVar17;
        iVar7 = uVar16 - (extraout_r1_04 * uVar18 +
                          (int)((ulonglong)uVar18 * (ulonglong)extraout_r0_04 >> 0x20) +
                         (uint)(uVar15 < uVar17));
        iVar11 = extraout_r1_04;
        uVar16 = extraout_r0_04;
        do {
          if ((iVar11 == 0) &&
             (uVar17 = (uint)((ulonglong)uVar19 * (ulonglong)uVar16 >> 0x20), iVar10 = 0,
             uVar17 < uVar20 ||
             uVar20 - uVar17 < (uint)((uint)((ulonglong)uVar19 * (ulonglong)uVar16) <= uVar9)))
          break;
          bVar23 = uVar16 == 0;
          uVar16 = uVar16 - 1;
          iVar11 = iVar11 - (uint)bVar23;
          bVar23 = CARRY4(uVar20,uVar18);
          uVar20 = uVar20 + uVar18;
          iVar14 = iVar7 + (uint)bVar23;
          iVar7 = 0;
          iVar10 = iVar11;
        } while (iVar14 == 0);
        uVar17 = (uint)((ulonglong)uVar19 * (ulonglong)uVar16);
        uVar22 = uVar9 - uVar17;
        __aeabi_uldivmod();
        uVar20 = (uint)((ulonglong)uVar18 * ZEXT48(extraout_r0_05));
        uVar8 = uVar22 - uVar20;
        iVar7 = (uVar15 - (iVar10 * uVar19 +
                           uVar16 * uVar18 + (int)((ulonglong)uVar19 * (ulonglong)uVar16 >> 0x20) +
                          (uint)(uVar9 < uVar17))) -
                (extraout_r1_05 * uVar18 + (int)((ulonglong)uVar18 * ZEXT48(extraout_r0_05) >> 0x20)
                + (uint)(uVar22 < uVar20));
        puVar6 = extraout_r0_05;
        iVar11 = extraout_r1_05;
        do {
          if ((iVar11 == 0) &&
             (uVar15 = (uint)((ulonglong)uVar19 * ZEXT48(puVar6) >> 0x20), iVar10 = 0,
             uVar15 < uVar8 ||
             uVar8 - uVar15 < (uint)((uint)((ulonglong)uVar19 * ZEXT48(puVar6)) <= local_3c)))
          break;
          bVar23 = puVar6 == (u128 *)0x0;
          puVar6 = (u128 *)((int)puVar6 + -1);
          iVar11 = iVar11 - (uint)bVar23;
          bVar23 = CARRY4(uVar8,uVar18);
          uVar8 = uVar8 + uVar18;
          iVar14 = iVar7 + (uint)bVar23;
          iVar7 = 0;
          iVar10 = iVar11;
        } while (iVar14 == 0);
        puVar21 = (u128 *)(ZEXT48(puVar6) * ZEXT48(local_28));
        uVar16 = iVar10 + uVar16;
        lVar3 = (ulonglong)uVar16 * ZEXT48(local_28);
        uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
        lVar1 = ZEXT48(puVar6) * (ulonglong)uVar12 + (ZEXT48(puVar6) * ZEXT48(local_28) >> 0x20);
        uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
        uVar15 = (uint)(ZEXT48(puVar6) * ZEXT48((u128 *)b_));
        uVar17 = (uint)(lVar3 + lVar1);
        lVar2 = ZEXT48(puVar6) * (ulonglong)b_._4_4_ + (ZEXT48(puVar6) * ZEXT48((u128 *)b_) >> 0x20)
        ;
        uVar8 = (uint)((ulonglong)lVar2 >> 0x20);
        lVar4 = (ulonglong)uVar16 * ZEXT48((u128 *)b_);
        uVar20 = (uint)((ulonglong)lVar4 >> 0x20);
        lVar1 = (ulonglong)uVar16 * (ulonglong)uVar12 +
                (ulonglong)
                CONCAT14(CARRY4(uVar18,uVar9) ||
                         CARRY4(uVar18 + uVar9,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                         (int)((ulonglong)(lVar3 + lVar1) >> 0x20));
        uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
        uVar19 = (uint)(lVar2 + lVar4);
        lVar3 = lVar1 + CONCAT44(uVar19,uVar15);
        uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
        iVar7 = -(uint)(CARRY4(uVar19,uVar18) ||
                       CARRY4(uVar19 + uVar18,(uint)CARRY4(uVar15,(uint)lVar1)));
        if ((((ulonglong)uVar16 * (ulonglong)b_._4_4_ +
              (ulonglong)
              CONCAT14(CARRY4(uVar8,uVar20) ||
                       CARRY4(uVar8 + uVar20,(uint)CARRY4((uint)lVar4,(uint)lVar2)),
                       (int)((ulonglong)(lVar2 + lVar4) >> 0x20)) != CONCAT44(iVar7,iVar7)) ||
            (a_._4_4_ <= uVar9 && (uint)((u128 *)lVar3 <= (u128 *)a_) <= a_._4_4_ - uVar9)) ||
           ((lVar3 == CONCAT44(a_._4_4_,(u128 *)a_) &&
            (in_r1 <= uVar17 && (uint)(puVar21 <= __return_storage_ptr__) <= in_r1 - uVar17)))) {
                    /* Unresolved local var: struct_{_u64,_u1_} sub_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} sub_mid2@[???] */
          bVar24 = local_28 <= puVar21;
          puVar21 = (u128 *)((int)puVar21 - (int)local_28);
          uVar15 = uVar17 - uVar12;
          bVar23 = uVar12 < uVar17;
          uVar17 = uVar17 - (uVar12 + !bVar24);
          puVar5 = (u128 *)-((bVar23 || uVar15 < bVar24) ^ 1);
          lVar3 = lVar3 + CONCAT44((int)puVar5 - (b_._4_4_ + (puVar5 < (u128 *)b_)),
                                   (int)puVar5 - (int)(u128 *)b_);
          puVar6 = (u128 *)((int)puVar6 + -1);
        }
        if (b_._8_4_ != (uint *)0x0) {
                    /* Unresolved local var: u128 * rem@[DW_OP_reg4(r4)]
                       Unresolved local var: struct_{_u64,_u1_} rem_lo@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi@[???]
                       Unresolved local var: struct_{_u64,_u1_} rem_hi2@[???] */
          uVar12 = (int)(u128 *)a_ - (int)(u128 *)lVar3;
          *b_._8_4_ = (int)__return_storage_ptr__ - (int)puVar21;
          b_._8_4_[1] = in_r1 - (uVar17 + (puVar21 > __return_storage_ptr__));
          uVar15 = (uVar17 < in_r1 || in_r1 - uVar17 < (uint)(puVar21 <= __return_storage_ptr__)) ^
                   1;
          b_._8_4_[2] = uVar12 - uVar15;
          b_._8_4_[3] = (a_._4_4_ -
                        ((int)((ulonglong)lVar3 >> 0x20) + (uint)((u128 *)a_ < (u128 *)lVar3))) -
                        (uint)(uVar12 < uVar15);
        }
      }
    }
  }
  else {
    puVar6 = (u128 *)0x0;
                    /* Unresolved local var: u128 * rem@[DW_OP_reg8(r8)] */
    if (b_._8_4_ != (uint *)0x0) {
      *b_._8_4_ = (uint)__return_storage_ptr__;
      b_._8_4_[1] = in_r1;
      b_._8_4_[2] = (uint)(u128 *)a_;
      b_._8_4_[3] = a_._4_4_;
    }
  }
  return puVar6;
}

