
void fmodq(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  u64 uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  uint *puVar2;
  int iVar3;
  int *piVar4;
  uint *puVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  bool bVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_78;
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  undefined4 uStack_44;
  uint local_40 [2];
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  local_70 = a.hi._4_4_;
  local_6c = (uint)a.hi;
  puVar2 = (uint *)a.lo;
                    /* Unresolved local var: f128 bmod@[???]
                       Unresolved local var: f128 amod@[???]
                       Unresolved local var: i32 expB@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar11 = in_stack_00000014 & 0x7fffffff;
  bVar15 = (uint)(-in_stack_00000010 < (uint)(-b.hi._4_4_ < (uint)((uint)b.hi == 0))) <=
           0x7fff0000 - uVar11;
  local_74 = in_stack_00000010;
  uVar6 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  uVar13 = (b.lo._4_4_ & 0x7fffffff) >> 0x10;
  if (0x7ffeffff < uVar11 && bVar15) {
    piVar4 = (int *)(DAT_00040464 + 0x3fdd0);
  }
  else if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar11 == 0)) {
    piVar4 = (int *)(DAT_00040468 + 0x3fe0c);
  }
  else {
    piVar4 = (int *)(DAT_00040470 + 0x3fdfc);
    if ((int)in_stack_00000014 < 0) {
      piVar4 = (int *)(DAT_0004046c + 0x3fdf8);
    }
  }
  a_00.lo._4_4_ = piVar4[1] & (uint)(*piVar4 == 0);
  uVar1 = a.hi;
  if ((0x7ffeffff < uVar11 && bVar15 || a_00.lo._4_4_ != 0) || (uVar13 == 0x7fff)) {
    a_00.lo._0_4_ = &local_58;
    a_00.hi = uVar1;
    __multf3(a_00,b);
    a_01.lo._0_4_ = &local_48;
    a_02.hi._4_4_ = local_54;
    a_02.hi._0_4_ = local_58;
    a_01.lo._4_4_ = b.hi._4_4_;
    a_01.hi = uVar1;
    __multf3(a_01,b);
    a_02.lo._0_4_ = &local_38;
    b_00.lo._4_4_ = local_4c;
    b_00.lo._0_4_ = local_50;
    b_00.hi._0_4_ = local_48;
    b_00.hi._4_4_ = uStack_44;
    a_02.lo._4_4_ = uStack_44;
    __divtf3(a_02,b_00);
  }
  else {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    uVar14 = b.lo._4_4_ & 0x7fffffff;
    if ((uVar14 < 0x7fff0000 ||
         0x7fff0000 - uVar14 < (uint)(-(uint)b.lo < (uint)(-local_70 < (uint)(local_6c == 0)))) &&
       (uVar11 < 0x7fff0000 ||
        0x7fff0000 - uVar11 <
        (uint)(-in_stack_00000010 < (uint)(-b.hi._4_4_ < (uint)((uint)b.hi == 0))))) {
      if ((((uint)b.hi != 0 || local_6c != 0) || (in_stack_00000010 != 0 || (uint)b.lo != 0)) ||
          ((b.hi._4_4_ != 0 || local_70 != 0) || (uVar11 != 0 || uVar14 != 0))) {
        if (uVar14 < uVar11 ||
            uVar11 - uVar14 <
            (uint)((uint)b.lo < in_stack_00000010 ||
                  in_stack_00000010 - (uint)b.lo <
                  (uint)(local_70 < b.hi._4_4_ ||
                        b.hi._4_4_ - local_70 < (uint)(local_6c <= (uint)b.hi)))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
          piVar4 = (int *)(DAT_0004047c + 0x40268);
          if (uVar14 <= uVar11 &&
              (uint)(in_stack_00000010 < (uint)b.lo ||
                    (uint)b.lo - in_stack_00000010 <
                    (uint)(b.hi._4_4_ < local_70 ||
                          local_70 - b.hi._4_4_ < (uint)((uint)b.hi <= local_6c))) <=
              uVar14 - uVar11) {
            piVar4 = (int *)(DAT_00040478 + 0x40260);
          }
          if ((piVar4[1] & 1U) != 0) goto LAB_00040290;
          goto LAB_000402d0;
        }
        goto LAB_0003fecc;
      }
      piVar4 = (int *)(DAT_00040474 + 0x40240);
      if ((*(uint *)(DAT_00040474 + 0x40244) & 1) == 0) {
LAB_000402d0:
        local_30 = (uint)b.lo;
        local_2c = b.lo._4_4_;
        goto LAB_00040440;
      }
LAB_00040290:
      if (*piVar4 != 0) goto LAB_000402d0;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
      uVar6 = b.lo._4_4_ & 0x7fffffff;
      if (uVar6 < 0x7fff0000 ||
          0x7fff0000 - uVar6 < (uint)(-(uint)b.lo < (uint)(-local_70 < (uint)(local_6c == 0)))) {
        if ((local_6c != 0 || (uint)b.lo != 0) || (local_70 != 0 || uVar6 != 0x7fff0000)) {
          puVar5 = &local_38;
          uVar6 = b.lo._4_4_ & 0x80000000;
          puVar7 = &local_30;
          b.lo._0_4_ = 0;
          local_6c = 0;
          local_70 = 0;
          goto LAB_00040400;
        }
        puVar5 = (uint *)(DAT_00040480 + 0x40388);
        goto LAB_000403d4;
      }
      puVar5 = &local_48;
      uVar6 = b.lo._4_4_ | 0x8000;
      puVar7 = local_40;
LAB_00040400:
      *puVar7 = (uint)b.lo;
      puVar7[1] = uVar6;
LAB_00040438:
      local_2c = puVar5[3];
      local_30 = puVar5[2];
      goto LAB_00040440;
    }
LAB_0003fecc:
    local_78 = b.hi._4_4_;
    if (uVar13 == 0) {
      b_01.hi = 0;
      b_01.lo = b.lo & 0x7fffffffffffffff;
      a_03.hi = uVar1;
      a_03.lo = ZEXT48(&local_68);
      __multf3(a_03,b_01);
      uVar13 = (local_5c >> 0x10) - 0x78;
      if (uVar6 == 0) goto LAB_00040028;
LAB_0003fef4:
      uVar8 = in_stack_00000014 & 0xffff | 0x10000;
      uVar11 = local_5c & 0xffff | 0x10000;
      local_58 = (uint)b.hi;
      uVar14 = uVar13;
      if ((int)uVar6 < (int)uVar13) {
LAB_000400cc:
        do {
          uVar13 = uVar6;
          uVar10 = local_60 - local_74;
          iVar3 = uVar11 - (uVar8 + (local_60 < local_74));
          uVar12 = local_64 - (local_78 + (local_58 > local_68));
          iVar9 = iVar3 - (uint)(uVar10 == 0);
          uVar6 = uVar10 - 1;
          if (local_78 < local_64 || local_64 - local_78 < (uint)(local_58 <= local_68)) {
            iVar9 = iVar3;
            uVar6 = uVar10;
          }
          if (iVar9 < 0) {
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
            uVar11 = uVar11 << 1 | local_60 >> 0x1f;
            local_60 = local_60 << 1 | local_64 >> 0x1f;
          }
          else {
            if ((uVar6 == 0 && local_68 - local_58 == 0) && (iVar9 == 0 && uVar12 == 0)) {
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
              uVar6 = b.lo._4_4_ & 0x7fffffff;
              if (0x7ffeffff < uVar6 &&
                  (uint)(-(uint)b.lo < (uint)(-local_70 < (uint)(local_6c == 0))) <=
                  0x7fff0000 - uVar6) {
                puVar5 = &local_48;
                uVar6 = b.lo._4_4_ | 0x8000;
                puVar7 = local_40;
                goto LAB_00040434;
              }
              if ((local_6c != 0 || (uint)b.lo != 0) || (local_70 != 0 || uVar6 != 0x7fff0000))
              goto LAB_00040420;
              puVar5 = (uint *)(DAT_00040484 + 0x403b0);
              goto LAB_000403d4;
            }
            uVar11 = iVar9 << 1 | uVar6 >> 0x1f;
            local_60 = uVar6 << 1 | uVar12 >> 0x1f;
            local_68 = local_68 - local_58;
            local_64 = uVar12;
          }
          local_64 = local_64 << 1 | local_68 >> 0x1f;
          uVar14 = uVar14 - 1;
          local_68 = local_68 << 1;
          uVar6 = uVar13;
        } while ((int)uVar13 < (int)uVar14);
      }
    }
    else {
      local_68 = local_6c;
      local_60 = (uint)b.lo;
      local_64 = local_70;
      local_5c = uVar14;
      if (uVar6 != 0) goto LAB_0003fef4;
LAB_00040028:
      b_02.hi = 0;
      b_02.lo = CONCAT44(in_stack_00000014,in_stack_00000010) & 0x7fffffffffffffff;
      a_04.hi = b.hi;
      a_04.lo = ZEXT48(&local_58);
      __multf3(a_04,b_02);
      local_78 = local_54;
      local_74 = local_50;
      uVar6 = (local_4c >> 0x10) - 0x78;
      uVar8 = local_4c & 0xffff | 0x10000;
      uVar11 = local_5c & 0xffff | 0x10000;
      uVar14 = uVar13;
      if ((int)uVar6 < (int)uVar13) goto LAB_000400cc;
    }
    uVar12 = local_60 - local_74;
    uVar8 = uVar11 - (uVar8 + (local_60 < local_74));
    uVar14 = uVar8 - (uVar12 == 0);
    uVar6 = uVar12 - 1;
    if (local_78 < local_64 || local_64 - local_78 < (uint)(local_58 <= local_68)) {
      uVar14 = uVar8;
      uVar6 = uVar12;
    }
    if (-1 < (int)uVar14) {
      bVar15 = local_68 < local_58;
      local_68 = local_68 - local_58;
      local_64 = local_64 - (local_78 + bVar15);
      local_60 = uVar6;
      uVar11 = uVar14;
      if ((uVar6 == 0 && local_68 == 0) && (uVar14 == 0 && local_64 == 0)) {
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
        uVar6 = b.lo._4_4_ & 0x7fffffff;
        if (uVar6 < 0x7fff0000 ||
            0x7fff0000 - uVar6 < (uint)(-(uint)b.lo < (uint)(-local_70 < (uint)(local_6c == 0)))) {
          if ((local_6c == 0 && (uint)b.lo == 0) && (local_70 == 0 && uVar6 == 0x7fff0000)) {
            puVar5 = (uint *)(DAT_00040488 + 0x403d8);
LAB_000403d4:
            local_6c = 0;
            local_70 = 0;
            goto LAB_00040438;
          }
LAB_00040420:
          uVar6 = b.lo._4_4_ & 0x80000000;
          puVar5 = &local_38;
          puVar7 = &local_30;
          b.lo._0_4_ = 0;
          local_6c = 0;
          local_70 = 0;
        }
        else {
          puVar5 = &local_48;
          uVar6 = b.lo._4_4_ | 0x8000;
          puVar7 = local_40;
        }
LAB_00040434:
        *puVar7 = (uint)b.lo;
        puVar7[1] = uVar6;
        goto LAB_00040438;
      }
    }
    uVar6 = local_64;
    if (uVar11 >> 0x10 == 0) {
      do {
        local_64 = uVar6 << 1 | local_68 >> 0x1f;
        uVar11 = uVar11 << 1 | local_60 >> 0x1f;
        local_60 = local_60 << 1 | uVar6 >> 0x1f;
        uVar13 = uVar13 - 1;
        local_68 = local_68 << 1;
        uVar6 = local_64;
      } while (uVar11 < 0x10000);
    }
    uVar6 = b.lo._4_4_ >> 0x10 & 0x8000;
    if (0 < (int)uVar13) {
      local_2c = (uVar11 & 0xffff) + (uVar6 | uVar13) * 0x10000;
      local_30 = local_60;
      local_70 = local_64;
      local_6c = local_68;
      goto LAB_00040440;
    }
    a_05.lo._4_4_ = (uVar11 & 0xffff) + (uVar13 + 0x78 | uVar6) * 0x10000;
    a_05.lo._0_4_ = &local_38;
    b_03.lo._4_4_ = a_05.lo._4_4_;
    b_03.lo._0_4_ = local_60;
    b_03.hi = 0;
    a_05.hi._4_4_ = local_64;
    a_05.hi._0_4_ = local_68;
    __multf3(a_05,b_03);
  }
  local_6c = local_38;
  local_70 = local_34;
LAB_00040440:
  *puVar2 = local_6c;
  puVar2[1] = local_70;
  puVar2[2] = local_30;
  puVar2[3] = local_2c;
  return;
}

