
void __fmodx(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  uint uVar7;
  uint uVar8;
  uint *puVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  compiler_rt_f80__struct_2_Abi a_03;
  compiler_rt_f80__struct_2_Abi a_04;
  compiler_rt_f80__struct_2_Abi a_05;
  ushort in_stack_00000020;
  uint local_98 [13];
  uint local_64;
  undefined4 local_60;
  undefined4 local_5c;
  u16 local_58;
  undefined2 uStack_56;
  undefined4 local_54;
  ushort local_50;
  undefined2 uStack_4e;
  undefined4 local_4c;
  uint local_48;
  uint local_44;
  ushort local_40;
  undefined8 local_38;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  uint local_24;
  ushort local_20;
  undefined4 local_1c;
  
  uVar7 = b._8_4_;
  a_04.mantissa._4_4_ = a._12_4_;
  uVar8 = a._8_4_;
  puVar9 = (uint *)a.mantissa;
  uVar13 = (uint)in_stack_00000020;
                    /* Unresolved local var: u80 bRep@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: i32 expB@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
  uVar12 = uVar13 & 0x7fff;
  local_54 = b._12_4_;
  local_58 = b.exponent;
  uStack_56 = b._10_2_;
  _local_50 = CONCAT22(uStack_4e,in_stack_00000020);
  local_64 = a_04.mantissa._4_4_;
  local_98[0xc] = uVar8;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  local_60 = CONCAT22(local_60._2_2_,(ushort)b.mantissa);
  uVar3 = a._8_8_;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((((uVar12 == 0x7fff) && (uVar7 != 0 || b._12_4_ != -0x80000000)) ||
      (((uVar7 != 0 || (in_stack_00000020 & 0x7fff) != 0) || b._12_4_ != 0 &&
       ((uVar7 != 0 || b._12_4_ != 0 || (uVar13 != 0)))))) &&
     (uVar12 != 0x7fff || uVar7 == 0 && b._12_4_ == -0x80000000)) {
    uVar10 = (ushort)b.mantissa & 0x7fff;
    if (uVar10 != 0x7fff) {
      uVar13 = uVar13 & 0x7fff;
      bVar1 = (uint)b._12_4_ < a_04.mantissa._4_4_;
      if (b._12_4_ == a_04.mantissa._4_4_) {
        bVar1 = uVar7 < uVar8;
      }
      uVar14 = (ushort)b.mantissa & 0x7fff;
      bVar2 = uVar13 < uVar14;
      if ((uVar13 ^ uVar14) == 0) {
        bVar2 = bVar1;
      }
      if (!bVar2) {
        a_03.mantissa._4_4_ = b._12_4_ ^ a_04.mantissa._4_4_;
        local_40 = (ushort)b.mantissa;
        if ((uVar7 == uVar8 && (uVar13 ^ uVar14) == 0) && a_03.mantissa._4_4_ == 0) {
          a_03.mantissa._0_4_ = &local_28;
          auVar4._8_8_ = 0;
          auVar4._0_8_ = uVar3;
          a_03._8_8_ = 0;
          __mulxf3(a_03,(compiler_rt_f80__struct_2_Abi)(auVar4 << 0x40));
          uVar8 = local_28;
          a_04.mantissa._4_4_ = local_24;
          local_40 = local_20;
        }
        goto LAB_00052bcc;
      }
      if (((ushort)b.mantissa & 0x7fff) == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
        local_98[9] = a_04.mantissa._4_4_;
        local_98[8] = uVar8;
        local_98[7] = 0;
        local_98[6] = 0;
        local_98[5] = 0;
        local_98[4] = 0;
        uVar10 = uVar14 << 0x10 | a_04.mantissa._4_4_ >> 0x10;
        iVar15 = 0x40;
        if (uVar8 << 0x10 != 0) {
          iVar15 = LZCOUNT(uVar8 << 0x10);
        }
        iVar11 = LZCOUNT(uVar8 >> 0x10 | a_04.mantissa._4_4_ << 0x10) + 0x20;
        if (uVar10 != 0) {
          iVar11 = LZCOUNT(uVar10);
        }
        iVar15 = iVar15 + 0x40;
        if ((uVar8 | a_04.mantissa._4_4_) >> 0x10 != 0 ||
            ((a_04.mantissa._4_4_ & 0xffff) != 0 || ((ushort)b.mantissa & 0x7fff) != 0)) {
          iVar15 = iVar11;
        }
        uVar10 = iVar15 + 0x70;
        iVar15 = -(uVar10 >> 3 & 0xc);
        a_04.mantissa._4_4_ = *(uint *)((int)local_98 + iVar15 + 0x20);
        uVar8 = a_04.mantissa._4_4_ << (uVar10 & 0x1f);
        a_04.mantissa._4_4_ =
             *(int *)((int)local_98 + iVar15 + 0x24) << (uVar10 & 0x1f) |
             (a_04.mantissa._4_4_ >> 1) >> (uVar10 & 0x1f ^ 0x1f);
        uVar10 = 1 - (uVar10 & 0x7f);
        if ((in_stack_00000020 & 0x7fff) == 0) goto LAB_00052d20;
LAB_00052a18:
        uVar13 = uVar10;
        if ((int)uVar12 < (int)uVar10) goto LAB_00052a24;
LAB_00052dac:
        uVar12 = 0;
        uVar14 = 0;
      }
      else {
        if ((in_stack_00000020 & 0x7fff) != 0) goto LAB_00052a18;
LAB_00052d20:
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
        local_98[0] = uVar7;
        local_98[1] = b._12_4_;
        iVar15 = LZCOUNT(uVar7) + 0x20;
        if (b._12_4_ != 0) {
          iVar15 = LZCOUNT(b._12_4_);
        }
        iVar15 = iVar15 + 0x40;
        if ((in_stack_00000020 & 0x7fff) != 0) {
          iVar15 = LZCOUNT(uVar13) + 0x20;
        }
        uVar12 = iVar15 + 0x40;
        iVar15 = -(uVar12 >> 3 & 0xc);
        uVar7 = *(uint *)((int)local_98 + iVar15);
        b._12_4_ = *(int *)((int)local_98 + iVar15 + 4) << (uVar12 & 0x1f) |
                   (uVar7 >> 1) >> (uVar12 & 0x1f ^ 0x1f);
        uVar7 = uVar7 << (uVar12 & 0x1f);
        uVar12 = 1 - (uVar12 & 0x7f);
        uVar13 = uVar10;
        if ((int)uVar10 <= (int)uVar12) goto LAB_00052dac;
LAB_00052a24:
        uVar10 = uVar12;
        uVar12 = 0;
        uVar14 = 0;
        do {
          bVar1 = uVar8 < uVar7;
          uVar16 = (uint)(a_04.mantissa._4_4_ < (uint)b._12_4_);
          if (a_04.mantissa._4_4_ == b._12_4_) {
            uVar16 = (uint)bVar1;
          }
          iVar15 = uVar14 - (uVar12 < uVar16);
          if (iVar15 < 0) {
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
            uVar14 = uVar14 << 1 | uVar12 >> 0x1f;
            uVar12 = uVar12 << 1 | a_04.mantissa._4_4_ >> 0x1f;
          }
          else {
            uVar12 = uVar12 - uVar16;
            uVar8 = uVar8 - uVar7;
            a_04.mantissa._4_4_ = (a_04.mantissa._4_4_ - b._12_4_) - (uint)bVar1;
            if ((uVar12 == 0 && uVar8 == 0) && (iVar15 == 0 && a_04.mantissa._4_4_ == 0)) {
              a_05.mantissa._0_4_ = &local_28;
              auVar6._8_8_ = 0;
              auVar6._0_8_ = uVar3;
              a_05.mantissa._4_4_ = b._12_4_;
              a_05._8_8_ = 0;
              __mulxf3(a_05,(compiler_rt_f80__struct_2_Abi)(auVar6 << 0x40));
              uVar8 = local_28;
              a_04.mantissa._4_4_ = local_24;
              local_40 = local_20;
              goto LAB_00052bcc;
            }
            uVar14 = iVar15 * 2 | uVar12 >> 0x1f;
            uVar12 = uVar12 * 2 | a_04.mantissa._4_4_ >> 0x1f;
          }
          uVar13 = uVar13 - 1;
          a_04.mantissa._4_4_ = a_04.mantissa._4_4_ << 1 | uVar8 >> 0x1f;
          uVar8 = uVar8 << 1;
        } while ((int)uVar10 < (int)uVar13);
      }
      bVar1 = uVar8 < uVar7;
      uVar13 = (uint)(a_04.mantissa._4_4_ < (uint)b._12_4_);
      if (a_04.mantissa._4_4_ == b._12_4_) {
        uVar13 = (uint)bVar1;
      }
      if (-1 < (int)(uVar14 - (uVar12 < uVar13))) {
        uVar8 = uVar8 - uVar7;
        a_04.mantissa._4_4_ = (a_04.mantissa._4_4_ - b._12_4_) - (uint)bVar1;
        if ((uVar12 == uVar13 && uVar8 == 0) &&
            (uVar14 == uVar12 < uVar13 && a_04.mantissa._4_4_ == 0)) {
          a_04.mantissa._0_4_ = &local_28;
          auVar5._8_8_ = 0;
          auVar5._0_8_ = uVar3;
          a_04._8_8_ = 0;
          __mulxf3(a_04,(compiler_rt_f80__struct_2_Abi)(auVar5 << 0x40));
          uVar8 = local_28;
          a_04.mantissa._4_4_ = local_24;
          local_40 = local_20;
          goto LAB_00052bcc;
        }
      }
      for (; -1 < (int)a_04.mantissa._4_4_; a_04.mantissa._4_4_ = a_04.mantissa._4_4_ << 1 | uVar7)
      {
        uVar7 = uVar8 >> 0x1f;
        uVar8 = uVar8 << 1;
        uVar10 = uVar10 - 1;
      }
      local_40 = (ushort)b.mantissa & 0x8000;
      if ((int)uVar10 < -0x3f) {
        uVar8 = 0;
        a_04.mantissa._4_4_ = 0;
      }
      else if ((int)uVar10 < 1) {
        uVar10 = 1 - uVar10;
        uVar7 = a_04.mantissa._4_4_ >> (uVar10 & 0x1f);
        uVar8 = (a_04.mantissa._4_4_ << 1) << ((uVar10 ^ 0x1f) & 0x1f) | uVar8 >> (uVar10 & 0x1f);
        a_04.mantissa._4_4_ = uVar7;
        if ((uVar10 & 0x20) != 0) {
          a_04.mantissa._4_4_ = 0;
          uVar8 = uVar7;
        }
      }
      else {
        local_40 = local_40 | (ushort)uVar10;
      }
      goto LAB_00052bcc;
    }
  }
  a_00.mantissa._0_4_ = &local_38;
  b_00.mantissa._4_4_ = local_5c;
  b_00.mantissa._0_4_ = local_60;
  b_00.exponent = b.exponent;
  b_00._10_2_ = b._10_2_;
  b_00._12_4_ = b._12_4_;
  a_00.mantissa._4_4_ = local_4c;
  a_00._8_8_ = uVar3;
  __mulxf3(a_00,b_00);
  a_01.mantissa._0_4_ = &local_28;
  a_01._12_4_ = local_64;
  a_01._8_4_ = local_98[0xc];
  b_01.mantissa._4_4_ = local_5c;
  b_01.mantissa._0_4_ = local_60;
  b_01.exponent = local_58;
  b_01._10_2_ = uStack_56;
  b_01._12_4_ = local_54;
  a_01.mantissa._4_4_ = local_4c;
  __mulxf3(a_01,b_01);
  a_02.mantissa._0_4_ = &local_48;
  b_02.mantissa._4_4_ = local_2c;
  b_02.mantissa._0_4_ = local_30;
  b_02._8_4_ = local_28;
  b_02._12_4_ = local_24;
  a_02.mantissa._4_4_ = local_1c;
  a_02._8_8_ = local_38;
  __divxf3(a_02,b_02);
  uVar8 = local_48;
  a_04.mantissa._4_4_ = local_44;
LAB_00052bcc:
  puVar9[1] = a_04.mantissa._4_4_;
  *puVar9 = uVar8;
  *(ushort *)(puVar9 + 2) = local_40;
  return;
}

