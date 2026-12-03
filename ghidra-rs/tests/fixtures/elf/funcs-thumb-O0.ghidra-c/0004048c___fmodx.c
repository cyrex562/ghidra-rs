
void __fmodx(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  uint *puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  bool bVar13;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  uint in_stack_00000010;
  undefined1 auStack_ae [38];
  uint local_88 [13];
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  local_88[9] = a._12_4_;
  local_88[8] = a._8_4_;
  puVar2 = (uint *)a.mantissa;
                    /* Unresolved local var: i32 expB@[???]
                       Unresolved local var: u80 bRep@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar11 = in_stack_00000010 & 0x7fff;
  uVar12 = (uint)b.mantissa & 0xffff;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((((uVar11 != 0x7fff) || (b._8_4_ == 0 && (b._12_4_ ^ 0x80000000) == 0)) &&
      ((uVar5 = 0, (uVar11 == 0 && b._8_4_ == 0) && b._12_4_ == 0 ||
       (uVar5 = b._8_4_ | b._12_4_, uVar5 == 0 && (in_stack_00000010 & 0xffff) == 0)))) ||
     ((uVar5 = 0x7fff, uVar11 == 0x7fff && (b._8_4_ != 0 || (b._12_4_ ^ 0x80000000) != 0) ||
      (uVar8 = (uint)b.mantissa & 0x7fff, uVar8 == 0x7fff)))) {
    a_00.mantissa._0_4_ = local_88 + 0xc;
    b_00.exponent = b.exponent;
    b_00._10_2_ = b._10_2_;
    b_00.mantissa = (ulonglong)uVar12;
    b_00._12_4_ = b._12_4_;
    a_00.mantissa._4_4_ = uVar5;
    a_00._8_8_ = a._8_8_;
    __mulxf3(a_00,b_00);
    a_01.mantissa._4_4_ = auStack_ae + -10;
    a_01.mantissa._0_4_ = &local_48;
    b_01.exponent = b.exponent;
    b_01._10_2_ = b._10_2_;
    b_01.mantissa = (ulonglong)uVar12;
    b_01._12_4_ = b._12_4_;
    a_01._8_8_ = a._8_8_;
    __mulxf3(a_01,b_01);
    a_02.mantissa._0_4_ = &local_38;
    b_02.mantissa._4_4_ = local_4c;
    b_02.mantissa._0_4_ = local_50;
    b_02._8_4_ = local_48;
    b_02._12_4_ = uStack_44;
    a_02.mantissa._4_4_ = uStack_44;
    a_02._12_4_ = local_54;
    a_02._8_4_ = local_88[0xc];
    __divxf3(a_02,b_02);
    uVar12 = (uint)local_30;
    goto LAB_0004062c;
  }
  uVar5 = (uint)b.mantissa & 0x7fff;
  uVar1 = (ushort)b.mantissa;
  local_38 = local_88[8];
  if (uVar5 < uVar11 ||
      uVar11 - uVar5 <
      (uint)(local_88[9] < (uint)b._12_4_ ||
            b._12_4_ - local_88[9] < (uint)(local_88[8] <= (uint)b._8_4_))) {
    if ((b._8_4_ != local_88[8] || uVar11 != uVar5) || b._12_4_ != local_88[9]) {
      local_34 = local_88[9];
      goto LAB_0004062c;
    }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u80 aAbs@[???] */
    uVar11 = (uint)b.mantissa & 0x7fff;
    if (uVar11 < 0x7fff ||
        0x7fff - uVar11 <
        (uint)(local_88[9] < 0x80000000 || 0x80000000 - local_88[9] < (uint)(local_88[8] == 0))) {
      if ((local_88[8] == 0 && uVar11 == 0x7fff) && local_88[9] == 0x80000000) {
        uVar12 = (uint)*(ushort *)(DAT_00040a34 + 0x4072c);
        local_34 = 0xc0000000;
        local_38 = 0;
        goto LAB_0004062c;
      }
LAB_00040a1c:
      uVar12 = (uint)(uVar1 & 0x8000);
      local_34 = 0;
      local_38 = 0;
      goto LAB_0004062c;
    }
LAB_00040970:
    uVar12 = (uint)b.mantissa & 0xffff;
    local_34 = local_88[9] | 0x40000000;
    local_38 = local_88[8];
  }
  else {
    if (uVar8 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      local_88[7] = 0;
      local_88[6] = 0;
      local_88[5] = 0;
      local_88[4] = 0;
      iVar4 = 0x40;
      uVar12 = uVar5 << 0x10 | local_88[9] >> 0x10;
      iVar9 = LZCOUNT(local_88[8] >> 0x10 | local_88[9] << 0x10) + 0x20;
      if (uVar12 != 0) {
        iVar9 = LZCOUNT(uVar12);
      }
      if (local_88[8] << 0x10 != 0) {
        iVar4 = LZCOUNT(local_88[8] << 0x10);
      }
      if ((local_88[8] | local_88[9]) >> 0x10 == 0 && ((local_88[9] & 0xffff) == 0 && uVar5 == 0)) {
        iVar9 = iVar4 + 0x40;
      }
      uVar12 = iVar9 + 0x70;
      uVar8 = uVar12 & 0x1f;
      iVar4 = -(uVar12 >> 3 & 0xc);
      local_38 = *(uint *)((int)local_88 + iVar4 + 0x20);
      uVar5 = *(int *)((int)local_88 + iVar4 + 0x24) << uVar8 | (local_38 >> 1) >> (uVar8 ^ 0x1f);
      local_38 = local_38 << uVar8;
      uVar8 = 1 - (uVar12 & 0x7f);
      if (uVar11 == 0) goto LAB_000407d8;
LAB_00040568:
      uVar12 = uVar8;
      if ((int)uVar11 < (int)uVar8) goto LAB_0004057c;
LAB_00040868:
      uVar10 = 0;
      uVar11 = 0;
    }
    else {
      uVar5 = local_88[9];
      if (uVar11 != 0) goto LAB_00040568;
LAB_000407d8:
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar4 = LZCOUNT(b._8_4_) + 0x20;
      local_88[1] = b._12_4_;
      if (b._12_4_ != 0) {
        iVar4 = LZCOUNT(b._12_4_);
      }
      iVar4 = iVar4 + 0x40;
      if (uVar11 != 0) {
        iVar4 = LZCOUNT(uVar11) + 0x20;
      }
      uVar11 = iVar4 + 0x40;
      local_88[0] = b._8_4_;
      uVar10 = uVar11 & 0x1f;
      iVar4 = -(uVar11 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_88 + iVar4);
      b._8_4_ = uVar12 << uVar10;
      b._12_4_ = *(int *)((int)local_88 + iVar4 + 4) << uVar10 | (uVar12 >> 1) >> (uVar10 ^ 0x1f);
      uVar11 = 1 - (uVar11 & 0x7f);
      uVar12 = uVar8;
      if ((int)uVar8 <= (int)uVar11) goto LAB_00040868;
LAB_0004057c:
      uVar8 = uVar11;
      uVar10 = 0;
      uVar11 = 0;
      do {
        uVar6 = uVar5 - (b._12_4_ + (uint)((uint)b._8_4_ > local_38));
        uVar3 = uVar10 - 1;
        uVar7 = uVar11 - (uVar10 == 0);
        if ((uint)b._12_4_ < uVar5 || uVar5 - b._12_4_ < (uint)((uint)b._8_4_ <= local_38)) {
          uVar3 = uVar10;
          uVar7 = uVar11;
        }
        if ((int)uVar7 < 0) {
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
          uVar11 = uVar11 << 1 | uVar10 >> 0x1f;
          uVar10 = uVar10 << 1 | uVar5 >> 0x1f;
        }
        else {
          if ((uVar3 == 0 && local_38 - b._8_4_ == 0) && (uVar7 == 0 && uVar6 == 0)) {
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u80 aAbs@[???] */
            uVar11 = (uint)b.mantissa & 0x7fff;
            if (0x7ffe < uVar11 &&
                (uint)(local_88[9] < 0x80000000 ||
                      0x80000000 - local_88[9] < (uint)(local_88[8] == 0)) <= 0x7fff - uVar11) {
              uVar12 = (uint)b.mantissa & 0xffff;
              local_34 = local_88[9] | 0x40000000;
              local_38 = local_88[8];
              goto LAB_0004062c;
            }
            if ((local_88[8] != 0 || uVar11 != 0x7fff) || local_88[9] != 0x80000000)
            goto LAB_00040a1c;
            iVar4 = DAT_00040a38 + 0x409dc;
            goto LAB_00040a00;
          }
          uVar11 = uVar7 << 1 | uVar3 >> 0x1f;
          uVar10 = uVar3 << 1 | uVar6 >> 0x1f;
          local_38 = local_38 - b._8_4_;
          uVar5 = uVar6;
        }
        uVar5 = uVar5 << 1 | local_38 >> 0x1f;
        uVar12 = uVar12 - 1;
        local_38 = local_38 << 1;
      } while ((int)uVar8 < (int)uVar12);
    }
    uVar7 = uVar10 - 1;
    uVar12 = uVar11 - (uVar10 == 0);
    if ((uint)b._12_4_ < uVar5 || uVar5 - b._12_4_ < (uint)((uint)b._8_4_ <= local_38)) {
      uVar7 = uVar10;
      uVar12 = uVar11;
    }
    if (-1 < (int)uVar12) {
      bVar13 = local_38 < (uint)b._8_4_;
      local_38 = local_38 - b._8_4_;
      uVar5 = uVar5 - (b._12_4_ + (uint)bVar13);
      if ((uVar7 == 0 && local_38 == 0) && (uVar12 == 0 && uVar5 == 0)) {
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u80 aAbs@[???] */
        uVar11 = (uint)b.mantissa & 0x7fff;
        if (uVar11 < 0x7fff ||
            0x7fff - uVar11 <
            (uint)(local_88[9] < 0x80000000 || 0x80000000 - local_88[9] < (uint)(local_88[8] == 0)))
        {
          if ((local_88[8] == 0 && uVar11 == 0x7fff) && local_88[9] == 0x80000000) {
            iVar4 = DAT_00040a3c + 0x40a04;
LAB_00040a00:
            uVar12 = (uint)*(ushort *)(iVar4 + 8);
            local_34 = 0xc0000000;
            local_38 = 0;
            goto LAB_0004062c;
          }
          goto LAB_00040a1c;
        }
        goto LAB_00040970;
      }
    }
    if (-1 < (int)uVar5) {
      do {
        uVar5 = uVar5 << 1 | local_38 >> 0x1f;
        uVar8 = uVar8 - 1;
        local_38 = local_38 << 1;
      } while (uVar5 < 0x80000000);
    }
    uVar12 = (uint)b.mantissa & 0x8000;
    if ((int)uVar8 < -0x3f) {
      local_34 = 0;
      local_38 = 0;
    }
    else if ((int)uVar8 < 1) {
      uVar11 = 1 - uVar8;
      local_38 = local_38 >> (uVar11 & 0xff) | uVar5 << (0x20 - uVar11 & 0xff);
      local_34 = uVar5 >> (uVar11 & 0xff);
      if (-1 < (int)(-uVar8 - 0x1f)) {
        local_34 = 0;
        local_38 = uVar5 >> (-uVar8 - 0x1f & 0xff);
      }
    }
    else {
      uVar12 = uVar12 | uVar8;
      local_34 = uVar5;
    }
  }
LAB_0004062c:
  *puVar2 = local_38;
  puVar2[1] = local_34;
  *(short *)(puVar2 + 2) = (short)uVar12;
  return;
}

