
void fmodq(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  uint uVar7;
  int *piVar8;
  uint uVar9;
  uint *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  compiler_rt_f128__struct_0_Abi__struct_1 a_06;
  compiler_rt_f128__struct_0_Abi__struct_1 a_07;
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint local_78;
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  uVar16 = a.hi._4_4_;
  uVar14 = (uint)a.hi;
  puVar10 = (uint *)a.lo;
                    /* Unresolved local var: f128 bmod@[???]
                       Unresolved local var: f128 amod@[???]
                       Unresolved local var: i32 expB@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 low@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar9 = in_stack_00000024 & 0x7fffffff;
  uVar12 = b.hi._4_4_;
  if (b.hi._4_4_ == 0) {
    uVar12 = (uint)b.hi;
  }
  bVar1 = 0x7fff0000 < uVar9;
  if ((uVar9 ^ 0x7fff0000) == 0) {
    bVar1 = in_stack_00000020 != 0;
  }
  if (in_stack_00000020 == 0 && (uVar9 ^ 0x7fff0000) == 0) {
    bVar1 = uVar12 != 0;
  }
  if (bVar1) {
    piVar8 = &__anon_973094272;
  }
  else if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar9 == 0)) {
    piVar8 = &__anon_973094274;
  }
  else {
    piVar8 = &__anon_973094277;
    if ((int)in_stack_00000024 < 0) {
      piVar8 = &__anon_973094276;
    }
  }
  uVar3 = a.hi;
  if ((bVar1 || (piVar8[1] & (uint)(*piVar8 == 0)) != 0) ||
     (uVar17 = (b.lo._4_4_ & 0x7fffffff) >> 0x10, uVar17 == 0x7fff)) {
    a_00.lo._0_4_ = &local_48;
    a_00.lo._4_4_ = in_stack_00000024;
    a_00.hi = uVar3;
    __multf3(a_00,b);
    a_01.lo._0_4_ = &local_38;
    a_01.lo._4_4_ = in_stack_00000024;
    a_01.hi = uVar3;
    __multf3(a_01,b);
    a_02.lo._0_4_ = &local_58;
    a_02.hi._4_4_ = local_44;
    a_02.hi._0_4_ = local_48;
    b_00.lo._4_4_ = local_3c;
    b_00.lo._0_4_ = local_40;
    b_00.hi._0_4_ = local_38;
    b_00.hi._4_4_ = local_34;
    a_02.lo._4_4_ = local_2c;
    __divtf3(a_02,b_00);
    b.lo._4_4_ = local_4c;
    b.lo._0_4_ = local_50;
    goto LAB_00052430;
  }
  uVar13 = b.lo._4_4_ & 0x7fffffff;
  uVar11 = 0x7fff0000;
  uVar15 = uVar16;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  if (uVar16 == 0) {
    uVar15 = uVar14;
  }
  bVar1 = 0x7fff0000 < uVar13;
  if ((uVar13 ^ 0x7fff0000) == 0) {
    bVar1 = (uint)b.lo != 0;
  }
  if ((uint)b.lo == 0 && (uVar13 ^ 0x7fff0000) == 0) {
    bVar1 = uVar15 != 0;
  }
  if (!bVar1) {
    bVar1 = 0x7fff0000 < uVar9;
    if ((uVar9 ^ 0x7fff0000) == 0) {
      bVar1 = in_stack_00000020 != 0;
    }
    uVar11 = in_stack_00000020 | uVar9 ^ 0x7fff0000;
    if (uVar11 == 0) {
      bVar1 = uVar12 != 0;
    }
    if (!bVar1) {
      uVar11 = uVar9 | uVar13;
      piVar8 = &__anon_973094274;
      if ((((uint)b.hi != 0 || uVar14 != 0) || (in_stack_00000020 != 0 || (uint)b.lo != 0)) ||
          ((b.hi._4_4_ != 0 || uVar16 != 0) || uVar11 != 0)) {
        uVar11 = uVar16 ^ b.hi._4_4_;
        uVar12 = uVar13 ^ uVar9;
        bVar1 = uVar16 < b.hi._4_4_;
        if (uVar11 == 0) {
          bVar1 = uVar14 < (uint)b.hi;
        }
        bVar2 = uVar13 < uVar9;
        if (uVar12 == 0) {
          bVar2 = (uint)b.lo < in_stack_00000020;
        }
        if (((uint)b.lo ^ in_stack_00000020) == 0 && uVar12 == 0) {
          bVar2 = bVar1;
        }
        if (bVar2) {
          piVar8 = &__anon_973094276;
        }
        else {
          uVar11 = uVar11 | uVar12;
          if ((uVar14 != (uint)b.hi || ((uint)b.lo ^ in_stack_00000020) != 0) || uVar11 != 0)
          goto LAB_00052510;
        }
      }
      local_58 = uVar14;
      local_54 = uVar16;
      if (((piVar8[1] & 1U) != 0) && (*piVar8 == 0)) {
        a_03.lo._0_4_ = &local_38;
        auVar4._8_8_ = 0;
        auVar4._0_8_ = uVar3;
        a_03.lo._4_4_ = uVar11;
        a_03.hi = 0;
        __multf3(a_03,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar4 << 0x40));
        b.lo._4_4_ = local_2c;
        local_58 = local_38;
        b.lo._0_4_ = local_30;
        local_54 = local_34;
      }
      goto LAB_00052430;
    }
  }
LAB_00052510:
  uVar12 = (in_stack_00000024 & 0x7fffffff) >> 0x10;
  uVar15 = (uint)b.lo;
  uVar7 = local_4c;
  if (uVar17 == 0) {
    a_04.lo._0_4_ = &local_78;
    b_01.hi = 0;
    b_01.lo = b.lo & 0x7fffffffffffffff;
    a_04.lo._4_4_ = uVar11;
    a_04.hi = uVar3;
    __multf3(a_04,b_01);
    uVar17 = (local_6c >> 0x10) - 0x78;
    uVar14 = local_78;
    uVar16 = local_74;
    uVar15 = local_70;
    uVar13 = local_6c;
    uVar7 = local_4c;
  }
  local_4c = uVar9;
  if (uVar12 == 0) {
    local_68 = (uint)b.hi;
    local_64 = b.hi._4_4_;
    a_05.lo._0_4_ = &local_58;
    b_02.hi = 0;
    b_02.lo = CONCAT44(in_stack_00000024,in_stack_00000020) & 0x7fffffffffffffff;
    a_05.lo._4_4_ = &_gp;
    a_05.hi = b.hi;
    local_5c = uVar9;
    local_4c = uVar7;
    __multf3(a_05,b_02);
    uVar12 = (local_4c >> 0x10) - 0x78;
    b.hi._4_4_ = local_54;
    b.hi._0_4_ = local_58;
    in_stack_00000020 = local_50;
  }
  uVar11 = local_4c & 0xffff | 0x10000;
  uVar9 = uVar13 & 0xffff | 0x10000;
  if ((int)uVar12 < (int)uVar17) {
    do {
      bVar1 = uVar14 < (uint)b.hi;
      uVar13 = (uint)(uVar16 < b.hi._4_4_);
      if (uVar16 == b.hi._4_4_) {
        uVar13 = (uint)bVar1;
      }
      a_08.lo._4_4_ =
           ((uVar9 - uVar11) - (uint)(uVar15 < in_stack_00000020)) -
           (uint)(uVar15 - in_stack_00000020 < uVar13);
      if (a_08.lo._4_4_ < 0) {
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
        uVar9 = uVar9 << 1 | uVar15 >> 0x1f;
        uVar15 = uVar15 << 1 | uVar16 >> 0x1f;
      }
      else {
        uVar13 = (uVar15 - in_stack_00000020) - uVar13;
        uVar14 = uVar14 - (uint)b.hi;
        uVar16 = (uVar16 - b.hi._4_4_) - (uint)bVar1;
        if ((uVar13 == 0 && uVar14 == 0) && (a_08.lo._4_4_ == 0 && uVar16 == 0)) {
          a_08.lo._0_4_ = &local_38;
          auVar6._8_8_ = 0;
          auVar6._0_8_ = uVar3;
          a_08.hi = 0;
          __multf3(a_08,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar6 << 0x40));
          b.lo._4_4_ = local_2c;
          local_58 = local_38;
          b.lo._0_4_ = local_30;
          local_54 = local_34;
          goto LAB_00052430;
        }
        uVar9 = a_08.lo._4_4_ * 2 | uVar13 >> 0x1f;
        uVar15 = uVar13 * 2 | uVar16 >> 0x1f;
      }
      uVar17 = uVar17 - 1;
      uVar16 = uVar16 << 1 | uVar14 >> 0x1f;
      uVar14 = uVar14 << 1;
    } while ((int)uVar12 < (int)uVar17);
    uVar17 = uVar12;
  }
  bVar1 = uVar14 < (uint)b.hi;
  uVar12 = (uint)(uVar16 < b.hi._4_4_);
  if (uVar16 == b.hi._4_4_) {
    uVar12 = (uint)bVar1;
  }
  uVar13 = ((uVar9 - uVar11) - (uint)(uVar15 < in_stack_00000020)) -
           (uint)(uVar15 - in_stack_00000020 < uVar12);
  if (-1 < (int)uVar13) {
    uVar15 = (uVar15 - in_stack_00000020) - uVar12;
    uVar14 = uVar14 - (uint)b.hi;
    uVar16 = (uVar16 - b.hi._4_4_) - (uint)bVar1;
    uVar9 = uVar13;
    if ((uVar15 == 0 && uVar14 == 0) && (uVar13 == 0 && uVar16 == 0)) {
      a_06.lo._0_4_ = &local_38;
      auVar5._8_8_ = 0;
      auVar5._0_8_ = uVar3;
      a_06.lo._4_4_ = uVar12;
      a_06.hi = 0;
      __multf3(a_06,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar5 << 0x40));
      b.lo._4_4_ = local_2c;
      local_58 = local_38;
      b.lo._0_4_ = local_30;
      local_54 = local_34;
      goto LAB_00052430;
    }
  }
  local_48 = uVar14;
  b.lo._0_4_ = uVar15;
  local_44 = uVar16;
  for (uVar12 = uVar9 >> 0x10; uVar12 == 0; uVar12 = uVar12 >> 0xf) {
    uVar12 = local_48 >> 0x1f;
    uVar14 = local_44 >> 0x1f;
    uVar16 = (uint)b.lo >> 0x1f;
    local_48 = local_48 << 1;
    uVar17 = uVar17 - 1;
    local_44 = local_44 << 1 | uVar12;
    b.lo._0_4_ = (uint)b.lo << 1 | uVar14;
    uVar12 = uVar9 & 0x7fffffff;
    uVar9 = uVar9 << 1 | uVar16;
  }
  uVar12 = b.lo._4_4_ >> 0x10 & 0x8000;
  if ((int)uVar17 < 1) {
    local_3c = uVar9 & 0xffff | (uVar17 + 0x78 & 0xffff | uVar12) << 0x10;
    a_07.lo._0_4_ = &local_38;
    b_03.lo._4_4_ = local_3c;
    b_03.lo._0_4_ = (uint)b.lo;
    b_03.hi = 0;
    a_07.lo._4_4_ = 0x3f870000;
    a_07.hi._4_4_ = local_44;
    a_07.hi._0_4_ = local_48;
    local_40 = (uint)b.lo;
    __multf3(a_07,b_03);
    b.lo._4_4_ = local_2c;
    local_58 = local_38;
    b.lo._0_4_ = local_30;
    local_54 = local_34;
  }
  else {
    b.lo._4_4_ = uVar9 & 0xffff | (uVar12 | uVar17 & 0xffff) << 0x10;
    local_58 = local_48;
    local_54 = local_44;
  }
LAB_00052430:
  puVar10[3] = b.lo._4_4_;
  puVar10[2] = (uint)b.lo;
  puVar10[1] = local_54;
  *puVar10 = local_58;
  return;
}

