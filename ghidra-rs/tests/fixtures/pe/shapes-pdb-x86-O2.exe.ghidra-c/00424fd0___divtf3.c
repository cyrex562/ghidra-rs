
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __divtf3(float16 *__return_storage_ptr__,float16 param_1,float16 param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  byte bVar10;
  byte bVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  int iVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  int iVar28;
  uint uVar29;
  byte bVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  uint uVar39;
  uint uVar40;
  uint uVar41;
  uint uVar42;
  uint uVar43;
  uint uVar44;
  uint uVar45;
  uint uVar46;
  bool bVar47;
  bool bVar48;
  undefined1 auVar49 [16];
  uint in_stack_0000002c;
  uint in_stack_00000030;
  uint local_ec;
  uint local_e4;
  uint local_e0;
  uint local_d8;
  uint local_d4;
  uint local_d0;
  uint local_cc;
  uint local_c4;
  uint local_bc;
  uint local_b8;
  int local_a8;
  uint local_a4;
  uint local_98;
  uint local_80 [4];
  undefined1 local_70 [16];
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined4 uStack_58;
  uint local_50 [16];
  
  local_a4 = param_2._8_4_;
  local_d0 = param_2._4_4_ & 0xffff;
  local_50[3] = in_stack_00000030 & 0xffff;
  uVar41 = (in_stack_00000030 ^ param_2._4_4_) & 0x80000000;
  uVar8 = in_stack_00000030 >> 0x10 & 0x7fff;
  uVar9 = param_2._4_4_ >> 0x10 & 0x7fff;
  auVar49._0_4_ = -(uint)(0x7fff8001 < (int)(uVar8 - 0x7fff ^ 0x80000000));
  auVar49._4_4_ = -(uint)(0x7fff8001 < (int)(uVar8 - 0x7fff ^ 0x80000000));
  auVar49._8_4_ = -(uint)(0x7fff8001 < (int)(uVar9 - 0x7fff ^ 0x80000000));
  auVar49._12_4_ = -(uint)(0x7fff8001 < (int)(uVar9 - 0x7fff ^ 0x80000000));
  iVar5 = movmskpd(in_stack_00000030 >> 0x10,auVar49);
  if (iVar5 != 3) {
    uVar16 = param_2._4_4_ & 0x7fffffff;
    local_cc = param_2._0_4_;
    if (0x7ffeffff < uVar16 &&
        (uint)(param_2._0_4_ < (param_1._12_4_ < (param_1._8_4_ == 0))) <= uVar16 + 0x80010000) {
      uVar41 = param_2._4_4_ | 0x8000;
      goto LAB_00425cfa;
    }
    local_98 = param_1._8_4_;
    uVar29 = in_stack_00000030 & 0x7fffffff;
    if (0x7ffeffff < uVar29 &&
        (uint)(in_stack_0000002c < (param_2._12_4_ < (param_2._8_4_ == 0))) <= uVar29 + 0x80010000)
    {
      uVar41 = in_stack_00000030 | 0x8000;
      param_2._0_4_ = in_stack_0000002c;
      param_1._8_4_ = param_2._8_4_;
      param_1._12_4_ = param_2._12_4_;
      goto LAB_00425cfa;
    }
    if ((uVar16 == 0x7fff0000 && param_1._12_4_ == 0) && (param_1._8_4_ == 0 && param_2._0_4_ == 0))
    {
      if ((uVar29 != 0x7fff0000 || param_2._12_4_ != 0) ||
          (param_2._8_4_ != 0 || in_stack_0000002c != 0)) {
        uVar41 = uVar41 | 0x7fff0000;
        param_1._8_4_ = 0;
        param_2._0_4_ = 0;
        param_1._12_4_ = 0;
        goto LAB_00425cfa;
      }
      uVar41 = 0x7fff8000;
    }
    else {
      if ((uVar29 == 0x7fff0000 && param_2._12_4_ == 0) &&
          (param_2._8_4_ == 0 && in_stack_0000002c == 0)) {
        param_1._8_4_ = 0;
        param_1._12_4_ = 0;
        param_2._0_4_ = 0;
        goto LAB_00425cfa;
      }
      if ((param_1._8_4_ == 0 && param_2._0_4_ == 0) && (param_1._12_4_ == 0 && uVar16 == 0)) {
        if ((param_2._8_4_ == 0 && in_stack_0000002c == 0) && (uVar29 == 0 && param_2._12_4_ == 0))
        {
          uVar41 = 0x7fff8000;
        }
      }
      else {
        if ((param_2._8_4_ != 0 || in_stack_0000002c != 0) || (param_2._12_4_ != 0 || uVar29 != 0))
        {
          if (uVar16 < 0x10000) {
            local_50[4] = 0;
            local_50[5] = 0;
            local_50[6] = 0;
            local_50[7] = 0;
            iVar5 = 0x1f;
            if (param_2._0_4_ != 0) {
              for (; param_2._0_4_ >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            iVar22 = 0x1f;
            if (local_d0 != 0) {
              for (; local_d0 >> iVar22 == 0; iVar22 = iVar22 + -1) {
              }
            }
            local_50[9] = param_1._12_4_;
            local_50[0xb] = local_d0;
            bVar30 = (byte)iVar5 ^ 0x1f | 0x20;
            if (local_d0 != 0) {
              bVar30 = (byte)iVar22 ^ 0x1f;
            }
            iVar5 = 0x1f;
            if (param_1._8_4_ != 0) {
              for (; param_1._8_4_ >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            local_50[8] = param_1._8_4_;
            bVar11 = 0x3f;
            if (param_1._8_4_ != 0) {
              bVar11 = (byte)iVar5;
            }
            iVar5 = 0x1f;
            if (param_1._12_4_ != 0) {
              for (; param_1._12_4_ >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            bVar10 = (byte)iVar5 ^ 0x1f;
            if (param_1._12_4_ == 0) {
              bVar10 = (bVar11 ^ 0x1f) + 0x20;
            }
            local_50[10] = param_2._0_4_;
            bVar11 = bVar10 + 0x40;
            if (param_2._0_4_ != 0 || local_d0 != 0) {
              bVar11 = bVar30;
            }
            bVar11 = bVar11 - 0xf;
            local_a8 = 1 - (uint)bVar11;
            iVar5 = (int)(char)-(bVar11 >> 3 & 0xc);
            uVar16 = *(uint *)((int)local_50 + iVar5 + 0x28);
            local_d0 = *(int *)((int)local_50 + iVar5 + 0x2c) << (bVar11 & 0x1f) |
                       uVar16 >> 0x20 - (bVar11 & 0x1f);
            uVar6 = *(uint *)((int)local_50 + iVar5 + 0x24);
            local_98 = *(uint *)((int)local_50 + iVar5 + 0x20);
            local_cc = uVar16 << (bVar11 & 0x1f) | uVar6 >> 0x20 - (bVar11 & 0x1f);
            param_1._12_4_ = uVar6 << (bVar11 & 0x1f) | local_98 >> 0x20 - (bVar11 & 0x1f);
            local_98 = local_98 << (bVar11 & 0x1f);
          }
          else {
            local_a8 = 0;
          }
          if (uVar29 < 0x10000) {
            iVar5 = 0x1f;
            if (in_stack_0000002c != 0) {
              for (; in_stack_0000002c >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            iVar22 = 0x1f;
            if (local_50[3] != 0) {
              for (; local_50[3] >> iVar22 == 0; iVar22 = iVar22 + -1) {
              }
            }
            local_60 = 0;
            uStack_5c = 0;
            uStack_58 = 0;
            bVar30 = (byte)iVar5 ^ 0x1f | 0x20;
            if (local_50[3] != 0) {
              bVar30 = (byte)iVar22 ^ 0x1f;
            }
            local_50[1] = param_2._12_4_;
            iVar5 = 0x1f;
            if (param_2._8_4_ != 0) {
              for (; param_2._8_4_ >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            bVar11 = 0x3f;
            if (param_2._8_4_ != 0) {
              bVar11 = (byte)iVar5;
            }
            iVar5 = 0x1f;
            if (param_2._12_4_ != 0) {
              for (; param_2._12_4_ >> iVar5 == 0; iVar5 = iVar5 + -1) {
              }
            }
            bVar10 = (byte)iVar5 ^ 0x1f;
            if (param_2._12_4_ == 0) {
              bVar10 = (bVar11 ^ 0x1f) + 0x20;
            }
            bVar11 = bVar10 + 0x40;
            if (in_stack_0000002c != 0 || local_50[3] != 0) {
              bVar11 = bVar30;
            }
            bVar11 = bVar11 - 0xf;
            local_50[0] = param_2._8_4_;
            iVar5 = (int)(char)-(bVar11 >> 3 & 0xc);
            local_a8 = (bVar11 - 1) + local_a8;
            uVar16 = *(uint *)((int)local_50 + iVar5 + 8);
            uVar29 = *(uint *)((int)local_50 + iVar5 + 4);
            local_50[3] = *(int *)((int)local_50 + iVar5 + 0xc) << (bVar11 & 0x1f) |
                          uVar16 >> 0x20 - (bVar11 & 0x1f);
            in_stack_0000002c = uVar16 << (bVar11 & 0x1f) | uVar29 >> 0x20 - (bVar11 & 0x1f);
            param_2._12_4_ =
                 uVar29 << (bVar11 & 0x1f) |
                 *(uint *)((int)local_50 + iVar5) >> 0x20 - (bVar11 & 0x1f);
            local_a4 = *(uint *)((int)local_50 + iVar5) << (bVar11 & 0x1f);
            local_c4 = param_1._12_4_;
          }
          else {
            local_c4 = param_1._12_4_;
          }
          goto LAB_004250af;
        }
        uVar41 = uVar41 | 0x7fff0000;
      }
    }
    param_1._8_4_ = 0;
    param_1._12_4_ = 0;
    param_2._0_4_ = 0;
    goto LAB_00425cfa;
  }
  local_c4 = param_1._12_4_;
  local_a8 = 0;
  local_cc = param_2._0_4_;
  local_98 = param_1._8_4_;
LAB_004250af:
  local_50[3] = local_50[3] | 0x10000;
  uVar31 = local_50[3] << 0xf | in_stack_0000002c >> 0x11;
  uVar6 = in_stack_0000002c << 0xf | param_2._12_4_ >> 0x11;
  uVar17 = 0xf9de6484 - uVar6;
  uVar12 = (0x7504f333 - uVar31) - (uint)(0xf9de6484 < uVar6);
  lVar1 = (ulonglong)uVar31 * (ulonglong)uVar17 + ((ulonglong)uVar6 * (ulonglong)uVar17 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar18 = (uint)((ulonglong)uVar6 * (ulonglong)uVar12 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar6 * (ulonglong)uVar12),(uint)lVar1);
  uVar29 = uVar13 + uVar18;
  lVar1 = (ulonglong)uVar31 * (ulonglong)uVar12 +
          (ulonglong)CONCAT14(CARRY4(uVar13,uVar18) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  iVar5 = (int)lVar1;
  uVar16 = -iVar5;
  uVar18 = -(uint)(iVar5 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar17 + ((ulonglong)uVar16 * (ulonglong)uVar17 >> 0x20);
  uVar32 = (uint)lVar1;
  uVar36 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar16 * (ulonglong)uVar12;
  uVar17 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)lVar1;
  uVar16 = (uint)CARRY4(uVar13,uVar32);
  uVar29 = uVar36 + uVar17;
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar12 +
          (ulonglong)CONCAT14(CARRY4(uVar36,uVar17) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  uVar16 = (uint)lVar1;
  uVar12 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar16 >> 0x1f;
  uVar17 = uVar16 * 2 | uVar13 + uVar32 >> 0x1f;
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar6 + ((ulonglong)uVar17 * (ulonglong)uVar6 >> 0x20);
  uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)((ulonglong)uVar17 * (ulonglong)uVar31 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar17 * (ulonglong)uVar31),(uint)lVar1);
  uVar29 = uVar13 + uVar18;
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar31 +
          (ulonglong)CONCAT14(CARRY4(uVar13,uVar18) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  iVar5 = (int)lVar1;
  uVar16 = -iVar5;
  uVar36 = -(uint)(iVar5 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar16 + ((ulonglong)uVar17 * (ulonglong)uVar16 >> 0x20);
  uVar32 = (uint)lVar1;
  uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar17 * (ulonglong)uVar36;
  uVar17 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)lVar1;
  uVar16 = (uint)CARRY4(uVar13,uVar32);
  uVar29 = uVar18 + uVar17;
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar36 +
          (ulonglong)CONCAT14(CARRY4(uVar18,uVar17) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  uVar16 = (uint)lVar1;
  uVar36 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar16 >> 0x1f;
  uVar18 = uVar16 * 2 | uVar13 + uVar32 >> 0x1f;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar6 + ((ulonglong)uVar18 * (ulonglong)uVar6 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar18 * (ulonglong)uVar31 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)uVar31),(uint)lVar1);
  uVar29 = uVar12 + uVar13;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar31 +
          (ulonglong)CONCAT14(CARRY4(uVar12,uVar13) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  iVar5 = (int)lVar1;
  uVar16 = -iVar5;
  uVar17 = -(uint)(iVar5 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar16 + ((ulonglong)uVar18 * (ulonglong)uVar16 >> 0x20);
  uVar32 = (uint)lVar1;
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar17;
  uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)lVar1;
  uVar16 = (uint)CARRY4(uVar13,uVar32);
  uVar29 = uVar12 + uVar18;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar17 +
          (ulonglong)CONCAT14(CARRY4(uVar12,uVar18) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  uVar16 = (uint)lVar1;
  uVar36 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar16 >> 0x1f;
  uVar18 = uVar16 * 2 | uVar13 + uVar32 >> 0x1f;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar6 + ((ulonglong)uVar18 * (ulonglong)uVar6 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar18 * (ulonglong)uVar31 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)uVar31),(uint)lVar1);
  uVar29 = uVar12 + uVar13;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar31 +
          (ulonglong)CONCAT14(CARRY4(uVar12,uVar13) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  iVar5 = (int)lVar1;
  uVar16 = -iVar5;
  uVar17 = -(uint)(iVar5 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar16 + ((ulonglong)uVar18 * (ulonglong)uVar16 >> 0x20);
  uVar32 = (uint)lVar1;
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar17;
  uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)lVar1;
  uVar16 = (uint)CARRY4(uVar13,uVar32);
  uVar29 = uVar12 + uVar18;
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar17 +
          (ulonglong)CONCAT14(CARRY4(uVar12,uVar18) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  uVar16 = (uint)lVar1;
  uVar18 = (int)((ulonglong)lVar1 >> 0x20) * 2 | uVar16 >> 0x1f;
  uVar17 = uVar16 * 2 | uVar13 + uVar32 >> 0x1f;
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar6 + ((ulonglong)uVar17 * (ulonglong)uVar6 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar17 * (ulonglong)uVar31 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar17 * (ulonglong)uVar31),(uint)lVar1);
  uVar29 = uVar12 + uVar13;
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar31 +
          (ulonglong)CONCAT14(CARRY4(uVar12,uVar13) || CARRY4(uVar29,uVar16),uVar29 + uVar16);
  iVar5 = (int)lVar1;
  uVar16 = -iVar5;
  uVar13 = -(uint)(iVar5 != 0) - (int)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar16 + ((ulonglong)uVar17 * (ulonglong)uVar16 >> 0x20);
  uVar36 = (uint)lVar1;
  uVar32 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar1 = (ulonglong)uVar17 * (ulonglong)uVar13;
  uVar17 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = (uint)lVar1;
  uVar16 = (uint)CARRY4(uVar12,uVar36);
  uVar29 = uVar17 + uVar32;
  uVar42 = uVar29 + uVar16;
  lVar1 = (ulonglong)uVar18 * (ulonglong)uVar13;
  uVar13 = (uint)lVar1;
  uVar18 = uVar13 + uVar42;
  uVar12 = uVar18 * 2 | uVar12 + uVar36 >> 0x1f;
  uVar33 = uVar12 - 1;
  uVar37 = ((((int)((ulonglong)lVar1 >> 0x20) +
              (uint)(CARRY4(uVar17,uVar32) || CARRY4(uVar29,uVar16)) + (uint)CARRY4(uVar13,uVar42))
             * 2 | uVar18 >> 0x1f) - 1) + (uint)(uVar12 != 0);
  uVar17 = param_2._12_4_ << 0xf | local_a4 >> 0x11;
  uVar7 = (uint)((ulonglong)uVar37 * (ulonglong)uVar31);
  uVar19 = (uint)((ulonglong)uVar37 * (ulonglong)uVar6 >> 0x20);
  uVar16 = (uint)((ulonglong)uVar37 * (ulonglong)uVar6);
  uVar20 = (uint)((ulonglong)uVar33 * (ulonglong)uVar31 >> 0x20);
  uVar29 = (uint)((ulonglong)uVar33 * (ulonglong)uVar31);
  uVar34 = uVar29 + uVar16;
  local_bc = (uint)((ulonglong)uVar33 * (ulonglong)uVar6);
  local_b8 = (uint)((ulonglong)uVar33 * (ulonglong)uVar6 >> 0x20);
  uVar16 = (uint)CARRY4(uVar29,uVar16);
  uVar18 = uVar20 + uVar19;
  uVar14 = uVar18 + uVar16;
  uVar15 = uVar14 + uVar7;
  lVar1 = (ulonglong)uVar37 * (ulonglong)uVar17;
  uVar32 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar13 = (uint)lVar1;
  lVar1 = (ulonglong)uVar37 * (ulonglong)(local_a4 << 0xf);
  uVar36 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = (uint)lVar1;
  lVar1 = (ulonglong)uVar33 * (ulonglong)uVar17;
  uVar42 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar17 = (uint)lVar1;
  uVar29 = (uint)CARRY4(uVar17,uVar12);
  uVar6 = uVar42 + uVar36;
  uVar38 = uVar6 + uVar29;
  uVar21 = uVar13 + local_bc;
  uVar43 = (uint)(CARRY4(uVar42,uVar36) || CARRY4(uVar6,uVar29));
  uVar29 = (uint)CARRY4(uVar13,local_bc);
  uVar6 = uVar32 + local_b8;
  uVar13 = uVar6 + uVar29;
  uVar36 = (uint)(CARRY4(uVar32,local_b8) || CARRY4(uVar6,uVar29));
  uVar42 = uVar21 + uVar38;
  uVar29 = (uint)CARRY4(uVar21,uVar38);
  uVar6 = uVar13 + uVar43;
  uVar32 = uVar6 + uVar29;
  uVar29 = (uint)(CARRY4(uVar13,uVar43) || CARRY4(uVar6,uVar29));
  uVar21 = uVar36 + uVar29;
  uVar38 = uVar32 + uVar34;
  uVar6 = (uint)CARRY4(uVar32,uVar34);
  uVar34 = uVar21 + uVar6;
  uVar13 = (uint)CARRY4(uVar17 + uVar12,
                        (uint)((ulonglong)uVar33 * (ulonglong)(local_a4 << 0xf) >> 0x20));
  iVar22 = uVar42 + uVar13;
  uVar13 = (uint)CARRY4(uVar42,uVar13);
  uVar12 = (uint)CARRY4(uVar38,uVar13);
  uVar17 = uVar34 + uVar15;
  iVar5 = uVar17 + uVar12;
  uVar23 = -iVar22;
  uVar32 = (uint)(iVar22 != 0);
  uVar42 = -(uVar38 + uVar13);
  uVar24 = uVar42 - uVar32;
  uVar32 = (uint)(uVar38 + uVar13 != 0 || uVar42 < uVar32);
  uVar42 = -iVar5;
  uVar43 = uVar42 - uVar32;
  uVar16 = -(uint)(iVar5 != 0 || uVar42 < uVar32) -
           ((uint)CARRY4(uVar36,uVar29) + (uint)CARRY4(uVar21,uVar6) +
            (uint)CARRY4(uVar34,(uint)CARRY4(uVar38,uVar13)) +
            (uint)(CARRY4(uVar20,uVar19) || CARRY4(uVar18,uVar16)) +
            (int)((ulonglong)uVar37 * (ulonglong)uVar31 >> 0x20) + (uint)CARRY4(uVar14,uVar7) +
           (uint)(CARRY4(uVar34,uVar15) || CARRY4(uVar17,uVar12)));
  lVar1 = (ulonglong)uVar16 * (ulonglong)uVar37;
  uVar32 = (uint)lVar1;
  lVar2 = (ulonglong)uVar43 * (ulonglong)uVar37;
  lVar3 = (ulonglong)uVar16 * (ulonglong)uVar33;
  uVar7 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar16 = (uint)lVar3;
  lVar3 = (ulonglong)uVar43 * (ulonglong)uVar33;
  local_d8 = (uint)lVar2;
  uVar31 = uVar16 + local_d8;
  local_bc = (uint)lVar3;
  local_b8 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar16 = (uint)CARRY4(uVar16,local_d8);
  local_d4 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar12 = uVar7 + local_d4;
  uVar38 = uVar12 + uVar16;
  uVar43 = uVar38 + uVar32;
  lVar2 = (ulonglong)uVar24 * (ulonglong)uVar37;
  uVar21 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar13 = (uint)lVar2;
  lVar2 = (ulonglong)uVar23 * (ulonglong)uVar37;
  uVar18 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar17 = (uint)lVar2;
  lVar2 = (ulonglong)uVar24 * (ulonglong)uVar33;
  uVar42 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar36 = (uint)lVar2;
  uVar29 = (uint)CARRY4(uVar36,uVar17);
  uVar6 = uVar18 + uVar42;
  uVar19 = uVar6 + uVar29;
  uVar14 = uVar13 + local_bc;
  uVar42 = (uint)(CARRY4(uVar18,uVar42) || CARRY4(uVar6,uVar29));
  uVar29 = (uint)CARRY4(uVar13,local_bc);
  uVar13 = uVar21 + local_b8;
  uVar34 = uVar13 + uVar29;
  uVar15 = uVar14 + uVar19;
  uVar6 = (uint)CARRY4(uVar14,uVar19);
  uVar18 = uVar34 + uVar42;
  uVar14 = uVar18 + uVar6;
  uVar21 = (uint)(CARRY4(uVar21,local_b8) || CARRY4(uVar13,uVar29));
  uVar29 = (uint)(CARRY4(uVar34,uVar42) || CARRY4(uVar18,uVar6));
  uVar42 = uVar21 + uVar29;
  uVar18 = uVar42 + uVar43;
  uVar34 = uVar18 + CARRY4(uVar14,uVar31);
  uVar6 = (uint)CARRY4((uint)((ulonglong)uVar23 * (ulonglong)uVar33 >> 0x20),uVar36 + uVar17);
  uVar36 = uVar15 + uVar6;
  uVar6 = (uint)CARRY4(uVar15,uVar6);
  iVar5 = uVar14 + uVar31 + uVar6;
  uVar6 = (uint)CARRY4(uVar14 + uVar31,uVar6);
  iVar22 = uVar34 + uVar6;
  uVar13 = (uint)(1 < uVar36);
  uVar17 = iVar5 - 1;
  uVar20 = uVar17 + uVar13;
  uVar4 = (ulonglong)(uVar36 - 2);
  uVar13 = (uint)(iVar5 != 0 || CARRY4(uVar17,uVar13));
  uVar17 = iVar22 - 1;
  uVar44 = uVar17 + uVar13;
  uVar39 = (uint)CARRY4(uVar21,uVar29) + (uint)CARRY4(uVar42,(uint)CARRY4(uVar14,uVar31)) +
           (uint)(CARRY4(uVar7,local_d4) || CARRY4(uVar12,uVar16)) + (int)((ulonglong)lVar1 >> 0x20)
           + (uint)CARRY4(uVar38,uVar32) +
           (uint)(CARRY4(uVar42,uVar43) || CARRY4(uVar18,(uint)CARRY4(uVar14,uVar31))) +
           (uint)CARRY4(uVar34,uVar6) + -1 + (uint)(iVar22 != 0 || CARRY4(uVar17,uVar13));
  uVar43 = local_cc << 2 | local_c4 >> 0x1e;
  uVar35 = local_d0 << 2 | local_cc >> 0x1e | 0x40000;
  uVar17 = local_c4 << 2 | local_98 >> 0x1e;
  uVar15 = (uint)((ulonglong)uVar35 * (ulonglong)uVar39);
  uVar32 = (uint)((ulonglong)uVar20 * (ulonglong)uVar35 >> 0x20);
  uVar29 = (uint)((ulonglong)uVar20 * (ulonglong)uVar35);
  uVar42 = (uint)((ulonglong)uVar44 * (ulonglong)uVar43 >> 0x20);
  uVar18 = (uint)((ulonglong)uVar44 * (ulonglong)uVar43);
  uVar7 = (uint)(uVar4 * uVar43 >> 0x20);
  uVar6 = (uint)(uVar4 * uVar43);
  uVar34 = (uint)((ulonglong)uVar17 * (ulonglong)uVar39 >> 0x20);
  uVar13 = (uint)((ulonglong)uVar17 * (ulonglong)uVar39);
  uVar14 = (uint)((ulonglong)uVar20 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar20 * (ulonglong)uVar17);
  uVar16 = local_98 * 4;
  uVar38 = (uint)((ulonglong)uVar44 * (ulonglong)uVar16 >> 0x20);
  uVar21 = (uint)((ulonglong)uVar44 * (ulonglong)uVar16);
  uVar23 = uVar12 + uVar6;
  uVar6 = (uint)CARRY4(uVar12,uVar6);
  uVar12 = uVar14 + uVar7;
  uVar36 = uVar12 + uVar6;
  uVar19 = uVar13 + uVar29;
  uVar29 = (uint)CARRY4(uVar13,uVar29);
  uVar13 = uVar34 + uVar32;
  uVar31 = uVar13 + uVar29;
  uVar24 = uVar19 + uVar18;
  uVar40 = (uint)(CARRY4(uVar34,uVar32) || CARRY4(uVar13,uVar29));
  uVar29 = (uint)CARRY4(uVar19,uVar18);
  uVar18 = uVar31 + uVar42;
  bVar47 = CARRY4(uVar31,uVar42) || CARRY4(uVar18,uVar29);
  uVar18 = uVar18 + uVar29;
  uVar29 = (uint)CARRY4(uVar23,uVar21);
  uVar32 = uVar36 + uVar38;
  bVar48 = CARRY4(uVar36,uVar38) || CARRY4(uVar32,uVar29);
  uVar32 = uVar32 + uVar29;
  uVar13 = (uint)bVar47;
  uVar36 = uVar15 + uVar40;
  uVar29 = uVar36 + uVar13;
  uVar7 = (uint)(CARRY4(uVar14,uVar7) || CARRY4(uVar12,uVar6));
  uVar6 = (uint)bVar48;
  uVar12 = uVar24 + uVar7;
  uVar45 = uVar12 + uVar6;
  uVar42 = (uint)CARRY4(uVar7,(uint)bVar48);
  uVar6 = (uint)(CARRY4(uVar24,uVar7) || CARRY4(uVar12,uVar6));
  uVar12 = uVar42 + uVar18;
  uVar34 = uVar12 + uVar6;
  uVar12 = (uint)(CARRY4(uVar42,uVar18) || CARRY4(uVar12,uVar6));
  uVar6 = uVar29 + uVar12;
  uVar24 = (uint)((ulonglong)uVar44 * (ulonglong)uVar35 >> 0x20);
  uVar14 = (uint)((ulonglong)uVar44 * (ulonglong)uVar35);
  uVar31 = (uint)(uVar4 * uVar35 >> 0x20);
  uVar18 = (uint)(uVar4 * uVar35);
  uVar33 = (uint)((ulonglong)uVar43 * (ulonglong)uVar39 >> 0x20);
  uVar38 = (uint)((ulonglong)uVar43 * (ulonglong)uVar39);
  uVar37 = (uint)((ulonglong)uVar20 * (ulonglong)uVar43 >> 0x20);
  uVar7 = (uint)((ulonglong)uVar20 * (ulonglong)uVar43);
  uVar25 = (uint)((ulonglong)uVar44 * (ulonglong)uVar17 >> 0x20);
  uVar43 = (uint)((ulonglong)uVar44 * (ulonglong)uVar17);
  uVar44 = (uint)(uVar4 * uVar17 >> 0x20);
  uVar26 = (uint)((ulonglong)uVar16 * (ulonglong)uVar39 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar16 * (ulonglong)uVar39);
  uVar27 = (uint)((ulonglong)uVar20 * (ulonglong)uVar16 >> 0x20);
  uVar16 = (uint)CARRY4((uint)((ulonglong)uVar20 * (ulonglong)uVar16),(uint)(uVar4 * uVar17));
  uVar42 = uVar27 + uVar44;
  uVar20 = uVar7 + uVar18;
  uVar18 = (uint)CARRY4(uVar7,uVar18);
  uVar17 = uVar37 + uVar31;
  uVar7 = uVar17 + uVar18;
  uVar46 = uVar20 + uVar19;
  uVar31 = (uint)(CARRY4(uVar37,uVar31) || CARRY4(uVar17,uVar18));
  uVar18 = (uint)CARRY4(uVar20,uVar19);
  uVar17 = uVar7 + uVar26;
  uVar19 = uVar17 + uVar18;
  uVar18 = (uint)(CARRY4(uVar7,uVar26) || CARRY4(uVar17,uVar18));
  uVar37 = uVar31 + uVar18;
  uVar26 = uVar46 + uVar43;
  uVar17 = (uint)CARRY4(uVar46,uVar43);
  uVar7 = uVar19 + uVar25;
  uVar20 = uVar7 + uVar17;
  uVar17 = (uint)(CARRY4(uVar19,uVar25) || CARRY4(uVar7,uVar17));
  uVar25 = uVar37 + uVar17;
  uVar43 = (uint)CARRY4(uVar31,uVar18) + (uint)CARRY4(uVar37,uVar17);
  uVar19 = uVar38 + uVar14;
  uVar18 = (uint)CARRY4(uVar38,uVar14);
  uVar7 = uVar33 + uVar24;
  uVar38 = uVar7 + uVar18;
  uVar17 = (uint)(CARRY4(uVar27,uVar44) || CARRY4(uVar42,uVar16));
  uVar16 = (uint)CARRY4(uVar42 + uVar16,uVar23 + uVar21);
  uVar42 = uVar17 + uVar32;
  bVar48 = CARRY4(uVar17,uVar32) || CARRY4(uVar42,uVar16);
  uVar42 = uVar42 + uVar16;
  uVar14 = (uint)bVar48;
  uVar31 = uVar19 + uVar34;
  uVar16 = (uint)CARRY4(uVar19,uVar34);
  uVar21 = uVar38 + uVar6;
  uVar19 = uVar21 + uVar16;
  uVar23 = uVar20 + uVar45;
  uVar17 = (uint)CARRY4(uVar20,uVar45);
  uVar32 = uVar31 + uVar25;
  uVar37 = uVar32 + uVar17;
  uVar44 = (uint)CARRY4(uVar14,(uint)CARRY4(uVar42,uVar26));
  uVar17 = (uint)(CARRY4(uVar31,uVar25) || CARRY4(uVar32,uVar17));
  uVar34 = uVar19 + uVar43;
  uVar20 = uVar34 + uVar17;
  uVar32 = (uint)CARRY4(uVar42,uVar26);
  uVar42 = uVar23 + uVar14;
  local_e0 = uVar42 + uVar32;
  uVar32 = (uint)(CARRY4(uVar23,uVar14) || CARRY4(uVar42,uVar32));
  uVar42 = uVar44 + uVar37;
  local_c4 = uVar42 + uVar32;
  uVar32 = (uint)(CARRY4(uVar44,uVar37) || CARRY4(uVar42,uVar32));
  local_d0 = uVar20 + uVar32;
  local_ec = (CONCAT11(bVar48,CARRY4(uVar33,uVar24) || CARRY4(uVar7,uVar18)) & 0xff) +
             (uint)CARRY4(uVar40,(uint)bVar47) +
             (int)((ulonglong)uVar35 * (ulonglong)uVar39 >> 0x20) +
             (uint)(CARRY4(uVar15,uVar40) || CARRY4(uVar36,uVar13)) + (uint)CARRY4(uVar29,uVar12) +
             (uint)(CARRY4(uVar38,uVar6) || CARRY4(uVar21,uVar16)) +
             (uint)(CARRY4(uVar19,uVar43) || CARRY4(uVar34,uVar17)) + (uint)CARRY4(uVar20,uVar32);
  local_a8 = (uVar9 - uVar8) + local_a8;
  if (local_ec < 0x20000) {
    uVar16 = (uint)((ulonglong)local_c4 * (ulonglong)local_a4 >> 0x20);
    uVar8 = (uint)((ulonglong)local_c4 * (ulonglong)local_a4);
    uVar29 = (uint)((ulonglong)local_e0 * (ulonglong)param_2._12_4_ >> 0x20);
    uVar9 = (uint)((ulonglong)local_e0 * (ulonglong)param_2._12_4_);
    uVar6 = (uint)((ulonglong)local_e0 * (ulonglong)local_a4 >> 0x20);
    iVar5 = (int)((ulonglong)local_e0 * (ulonglong)local_a4);
    uVar13 = uVar9 + uVar8;
    uVar8 = (uint)CARRY4(uVar9,uVar8);
    uVar9 = uVar29 + uVar16;
    iVar28 = uVar13 + uVar6;
    lVar1 = (ulonglong)local_d0 * (ulonglong)local_a4 +
            (ulonglong)local_c4 * (ulonglong)param_2._12_4_ +
            (ulonglong)local_e0 * (ulonglong)in_stack_0000002c +
            (ulonglong)CONCAT14(CARRY4(uVar29,uVar16) || CARRY4(uVar9,uVar8),uVar9 + uVar8) +
            CONCAT44(local_e0 * local_50[3] + local_c4 * in_stack_0000002c +
                     param_2._12_4_ * local_d0 + local_a4 * local_ec,(uint)CARRY4(uVar13,uVar6));
    iVar22 = (int)lVar1;
    uVar8 = -iVar28;
    uVar29 = uVar8 - (iVar5 != 0);
    uVar8 = (uint)(iVar28 != 0 || uVar8 < (iVar5 != 0));
    uVar9 = -iVar22;
    uVar16 = uVar9 - uVar8;
    iVar22 = (local_98 * 0x20000 - (int)((ulonglong)lVar1 >> 0x20)) -
             (uint)(iVar22 != 0 || uVar9 < uVar8);
    local_a8 = local_a8 + -1;
    if (local_a8 < 0x4000) goto LAB_00425961;
LAB_00425ab7:
    uVar41 = uVar41 | 0x7fff0000;
  }
  else {
    local_e0 = local_e0 >> 1 | local_c4 * -0x80000000;
    local_c4 = local_c4 >> 1 | local_d0 * -0x80000000;
    local_d0 = local_d0 >> 1 | local_ec * -0x80000000;
    local_ec = local_ec >> 1;
    uVar29 = (uint)((ulonglong)local_c4 * (ulonglong)local_a4 >> 0x20);
    uVar8 = (uint)((ulonglong)local_c4 * (ulonglong)local_a4);
    uVar6 = (uint)((ulonglong)local_e0 * (ulonglong)param_2._12_4_ >> 0x20);
    uVar9 = (uint)((ulonglong)local_e0 * (ulonglong)param_2._12_4_);
    uVar13 = (uint)((ulonglong)local_e0 * (ulonglong)local_a4 >> 0x20);
    iVar5 = (int)((ulonglong)local_e0 * (ulonglong)local_a4);
    uVar16 = uVar9 + uVar8;
    uVar8 = (uint)CARRY4(uVar9,uVar8);
    uVar9 = uVar6 + uVar29;
    iVar22 = uVar16 + uVar13;
    lVar1 = (ulonglong)local_e0 * (ulonglong)in_stack_0000002c +
            (ulonglong)local_c4 * (ulonglong)param_2._12_4_ +
            (ulonglong)local_d0 * (ulonglong)local_a4 +
            (ulonglong)CONCAT14(CARRY4(uVar6,uVar29) || CARRY4(uVar9,uVar8),uVar9 + uVar8) +
            CONCAT44(local_c4 * in_stack_0000002c + param_2._12_4_ * local_d0 +
                     local_e0 * local_50[3] + local_a4 * local_ec,(uint)CARRY4(uVar16,uVar13));
    iVar28 = (int)lVar1;
    uVar8 = -iVar22;
    uVar29 = uVar8 - (iVar5 != 0);
    uVar8 = (uint)(iVar22 != 0 || uVar8 < (iVar5 != 0));
    uVar9 = -iVar28;
    uVar16 = uVar9 - uVar8;
    iVar22 = (local_98 * 0x10000 - (int)((ulonglong)lVar1 >> 0x20)) -
             (uint)(iVar28 != 0 || uVar9 < uVar8);
    if (0x3fff < local_a8) goto LAB_00425ab7;
LAB_00425961:
    local_e4 = -iVar5;
    if (-0x3fff < local_a8) {
      uVar6 = iVar22 << 1 | uVar16 >> 0x1f;
      uVar8 = uVar16 << 1 | uVar29 >> 0x1f;
      uVar9 = uVar29 << 1 | local_e4 >> 0x1f;
      uVar8 = (uint)(local_50[3] <= uVar6 &&
                    (uint)(uVar8 < in_stack_0000002c ||
                          uVar8 - in_stack_0000002c <
                          (uint)(uVar9 < param_2._12_4_ ||
                                uVar9 - param_2._12_4_ < (uint)((uint)(iVar5 * -2) < local_a4))) <=
                    uVar6 - local_50[3]);
      param_1._8_4_ = uVar8 + local_e0;
      uVar8 = (uint)CARRY4(uVar8,local_e0);
      param_1._12_4_ = local_c4 + uVar8;
      uVar8 = (uint)CARRY4(local_c4,uVar8);
      param_2._0_4_ = local_d0 + uVar8;
      uVar41 = (local_ec & 0xffff | uVar41) + (local_a8 + 0x3fff) * 0x10000 +
               (uint)CARRY4(local_d0,uVar8);
      goto LAB_00425cfa;
    }
    if (local_a8 + 0x3fff != 0) {
      bVar30 = 2 - (char)local_a8;
      if ((bVar30 & 0x7f) < 0x71) {
        uVar6 = iVar22 << 1 | uVar16 >> 0x1f;
        uVar8 = uVar16 << 1 | uVar29 >> 0x1f;
        uVar9 = uVar29 << 1 | local_e4 >> 0x1f;
        uVar8 = (uint)(local_50[3] < uVar6 ||
                      local_50[3] - uVar6 <
                      (uint)(in_stack_0000002c < uVar8 ||
                            in_stack_0000002c - uVar8 <
                            (uint)(param_2._12_4_ < uVar9 ||
                                  param_2._12_4_ - uVar9 < (uint)(local_a4 < (uint)(iVar5 * -2)))));
        local_80[0] = local_e0 + uVar8;
        uVar8 = (uint)CARRY4(local_e0,uVar8);
        local_80[1] = local_c4 + uVar8;
        uVar8 = (uint)CARRY4(local_c4,uVar8);
        local_80[2] = local_d0 + uVar8;
        local_70 = (undefined1  [16])0x0;
        local_80[3] = local_ec + CARRY4(local_d0,uVar8);
        uVar29 = (uint)((bVar30 & 0x60) >> 3);
        uVar8 = *(uint *)((int)local_80 + uVar29 + 4);
        uVar9 = *(uint *)((int)local_80 + uVar29 + 8);
        uVar16 = *(uint *)((int)local_80 + uVar29 + 0xc);
        param_1._12_4_ = uVar8 >> (bVar30 & 0x1f) | uVar9 << 0x20 - (bVar30 & 0x1f);
        param_2._0_4_ = uVar9 >> (bVar30 & 0x1f) | uVar16 << 0x20 - (bVar30 & 0x1f);
        param_1._8_4_ =
             *(uint *)((int)local_80 + uVar29) >> (bVar30 & 0x1f) | uVar8 << 0x20 - (bVar30 & 0x1f);
        uVar41 = uVar16 >> (bVar30 & 0x1f) & 0xffff | uVar41;
      }
      else {
        param_1._8_4_ = 0;
        param_1._12_4_ = 0;
        param_2._0_4_ = 0;
      }
      goto LAB_00425cfa;
    }
    uVar6 = iVar22 << 1 | uVar16 >> 0x1f;
    uVar8 = uVar16 << 1 | uVar29 >> 0x1f;
    uVar9 = uVar29 << 1 | local_e4 >> 0x1f;
    uVar8 = (uint)(local_50[3] < uVar6 ||
                  local_50[3] - uVar6 <
                  (uint)(in_stack_0000002c < uVar8 ||
                        in_stack_0000002c - uVar8 <
                        (uint)(param_2._12_4_ < uVar9 ||
                              param_2._12_4_ - uVar9 < (uint)(local_a4 < (uint)(iVar5 * -2)))));
    param_1._8_4_ = local_e0 + uVar8;
    uVar8 = (uint)CARRY4(local_e0,uVar8);
    param_1._12_4_ = local_c4 + uVar8;
    uVar8 = (uint)CARRY4(local_c4,uVar8);
    param_2._0_4_ = local_d0 + uVar8;
    uVar8 = (local_ec & 0xffff) + (uint)CARRY4(local_d0,uVar8);
    if (uVar8 < 0x10000) {
      uVar41 = uVar8 | uVar41;
      goto LAB_00425cfa;
    }
    uVar41 = uVar41 | 0x10000;
  }
  param_1._8_4_ = 0;
  param_1._12_4_ = 0;
  param_2._0_4_ = 0;
LAB_00425cfa:
  *(uint *)__return_storage_ptr__ = param_1._8_4_;
  *(uint *)((int)__return_storage_ptr__ + 4) = param_1._12_4_;
  *(uint *)((int)__return_storage_ptr__ + 8) = param_2._0_4_;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = uVar41;
  return __return_storage_ptr__;
}

