
void exp(f128 x)

{
  uint uVar1;
  ulonglong uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  compiler_rt_f128__struct_0_Abi__struct_1 b_06;
  compiler_rt_f128__struct_0_Abi__struct_1 b_07;
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  bool bVar3;
  int *in_r0;
  uint uVar4;
  int *piVar5;
  uint uVar6;
  u64 *in_r1;
  uint uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  bool bVar16;
  u64 *puVar17;
  undefined1 in_q1 [16];
  double dVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  compiler_rt_f128__struct_0_Abi__struct_1 a_06;
  compiler_rt_f128__struct_0_Abi__struct_1 a_07;
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  compiler_rt_f128__struct_0_Abi__struct_1 a_09;
  uint local_1c0 [5];
  uint local_1ac;
  uint local_1a8;
  uint local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined4 local_190;
  undefined4 local_18c;
  undefined4 local_188;
  undefined4 local_184;
  uint auStack_180 [7];
  uint local_164;
  undefined4 local_160;
  undefined4 local_15c;
  undefined4 local_158;
  undefined4 local_154;
  int local_150;
  int iStack_14c;
  int iStack_148;
  int iStack_144;
  undefined1 local_140 [16];
  uint local_130;
  uint uStack_12c;
  uint uStack_128;
  uint uStack_124;
  undefined1 local_120 [16];
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined8 local_100;
  undefined8 uStack_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  undefined1 local_b0 [16];
  undefined1 local_a0 [16];
  u64 local_90;
  u64 local_88;
  undefined8 local_80;
  undefined8 local_78;
  int local_70;
  uint uStack_6c;
  uint local_68;
  uint local_64;
  
  uVar4 = *(uint *)((int)in_r1 + 0xc);
  iVar10 = (int)*in_r1;
  iVar8 = *(int *)((int)in_r1 + 4);
  local_80 = *in_r1;
  puVar17 = in_r1 + 1;
  iVar14 = (int)*puVar17;
  local_78 = *puVar17;
  uVar13 = uVar4 & 0x7fffffff;
  if ((~uVar4 & 0x7fff0000) == 0) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    if (uVar13 < 0x7fff0000 ||
        0x7fff0000 - uVar13 < (uint)((uint)-iVar14 < (uint)((uint)-iVar8 < (uint)(iVar10 == 0)))) {
      if ((int)uVar4 < 0) {
        in_r1 = (u64 *)(DAT_00046940 + 0x45f14);
      }
      local_70 = (int)*in_r1;
      uStack_6c = *(uint *)((int)in_r1 + 4);
      local_68 = (uint)in_r1[1];
      local_64 = *(uint *)((int)in_r1 + 0xc);
      goto LAB_00045f54;
    }
    piVar5 = (int *)(DAT_00046948 + 0x45e98);
LAB_00045f50:
    local_70 = *piVar5;
    uStack_6c = piVar5[1];
    local_68 = piVar5[2];
    local_64 = piVar5[3];
  }
  else {
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    if (uVar13 < 0x7fff0000 ||
        0x7fff0000 - uVar13 < (uint)((uint)-iVar14 < (uint)((uint)-iVar8 < (uint)(iVar10 == 0)))) {
      if ((0x400c76ff < uVar13) &&
         ((iVar10 != 0 || iVar14 != 0) || (iVar8 != 0 || uVar13 != 0x400c7700))) {
        if ((int)uVar4 < 0) {
          local_70 = 0;
          uStack_6c = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
          local_68 = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
          local_64 = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
          goto LAB_00045f54;
        }
        piVar5 = (int *)(DAT_00046958 + 0x45f54);
        goto LAB_00045f50;
      }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if (uVar13 < 0x3f8d0000) {
        puVar11 = (uint *)(DAT_0004694c + 0x4601c);
      }
      else {
        puVar11 = (uint *)(DAT_00046954 + 0x4603c);
        if ((iVar10 == 0 && iVar14 == 0) && (iVar8 == 0 && uVar13 == 0x3f8d0000)) {
          puVar11 = (uint *)(DAT_00046950 + 0x46034);
        }
      }
    }
    else {
      puVar11 = (uint *)(DAT_00046944 + 0x45eb8);
    }
    if ((~*puVar11 & 0x80000000) != 0 || (~puVar11[1] & 1) != 0) {
                    /* Unresolved local var: f128 n@[???]
                       Unresolved local var: i32 ni@[???]
                       Unresolved local var: i32 n2@[???]
                       Unresolved local var: i32 n1@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: f128 r_hi@[???]
                       Unresolved local var: f128 r_lo@[???]
                       Unresolved local var: f128 pr@[???] */
      a.lo._0_4_ = local_140;
      b.hi._0_4_ = 0xfda0d23a;
      b.lo = *puVar17;
      b.hi._4_4_ = 0xe1777d0f;
      a.lo._4_4_ = 0x40057154;
      a.hi = *in_r1;
      __multf3(a,b);
      round_f128();
      uVar7 = local_64;
      uVar13 = local_68;
      uVar4 = uStack_6c;
      iVar10 = local_70;
      a_00.hi._4_4_ = uStack_6c;
      a_00.hi._0_4_ = local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i32 result@[???] */
      uVar6 = (local_64 & 0x7fffffff) >> 0x10;
      if ((0x3ffe < uVar6) && (0xffffffdf < uVar6 - 0x401e && uVar6 != 0x3ffe)) {
        local_154 = 0;
        local_158 = 0;
        local_15c = 0;
        local_160 = 0;
        auStack_180[4] = local_70;
        auStack_180[5] = uStack_6c;
        auStack_180[6] = local_68;
        local_164 = local_64 & 0xffff | 0x10000;
      }
      b_00.lo._4_4_ = local_64;
      b_00.lo._0_4_ = local_68;
      b_00.hi._0_4_ = 0x67300000;
      b_00.hi._4_4_ = 0xf35793c7;
      a_00.lo._4_4_ = 0x2fefa39e;
      a_00.lo._0_4_ = &local_130;
      __multf3(a_00,b_00);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
      local_90 = *in_r1;
      local_88 = in_r1[1];
      local_80 = CONCAT44(uStack_12c ^ DAT_000462c0._4_4_,local_130 ^ (uint)DAT_000462c0);
      local_78 = CONCAT44(uStack_124 ^ DAT_000462c8._4_4_,uStack_128 ^ (uint)DAT_000462c8);
      add_f128(x,(f128)in_q1);
      a_01.lo._0_4_ = local_120;
      b_01.lo._4_4_ = uVar7;
      b_01.lo._0_4_ = uVar13;
      b_01.hi._0_4_ = 0x16c5068c;
      b_01.hi._4_4_ = 0x93394c5b;
      a_01.lo._4_4_ = 0x57a079a1;
      a_01.hi._4_4_ = uVar4;
      a_01.hi._0_4_ = iVar10;
      __multf3(a_01,b_01);
                    /* Unresolved local var: f64 a8@[???]
                       Unresolved local var: f64 a9@[???]
                       Unresolved local var: f64 a10@[???]
                       Unresolved local var: f64 a11@[???]
                       Unresolved local var: f128 r@[???]
                       Unresolved local var: f128 rr@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a10_11@[???]
                       Unresolved local var: f64 a8_9@[???]
                       Unresolved local var: f64 ss@[???]
                       Unresolved local var: f64 a8_11@[???]
                       Unresolved local var: f128 a2_11@[???] */
      add_f128(x,(f128)in_q1);
      uVar13 = local_64;
      uVar4 = uStack_6c;
      iVar10 = local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
      uVar7 = local_64 & 0x7fffffff;
      a_04.hi._4_4_ = uStack_6c;
      a_04.hi._0_4_ = local_70;
      a_03.hi._4_4_ = uStack_6c;
      a_03.hi._0_4_ = local_70;
      a_02.hi._4_4_ = uStack_6c;
      a_02.hi._0_4_ = local_70;
      if (uVar7 + 0xc3ff0000 < uVar7 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
        uVar9 = uStack_6c >> 0x1c | local_68 << 4;
        uVar7 = uStack_6c & 0xfffffff;
        uVar6 = local_64 << 4 | local_68 >> 0x1c;
        if (uVar7 < 0x8000000 || 0x8000000 - uVar7 < (uint)(local_70 == 0)) {
          uVar6 = uVar6 + 0x40000000;
          if (local_70 == 0 && uVar7 == 0x8000000) {
            uVar15 = uStack_6c >> 0x1c & 1;
            bVar16 = CARRY4(uVar9,uVar15);
            uVar9 = uVar9 + uVar15;
            uVar6 = uVar6 + bVar16;
          }
        }
        else {
          bVar16 = 0xfffffffe < uVar9;
          uVar9 = uVar9 + 1;
          uVar6 = uVar6 + 0x40000000 + (uint)bVar16;
        }
      }
      else if (uVar7 < 0x7fff0000 ||
               0x7fff0000 - uVar7 < (uint)(-local_68 < (uint)(-uStack_6c < (uint)(local_70 == 0))))
      {
        if (uVar7 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
          uVar15 = 0x3c01 - (uVar7 >> 0x10);
          uVar9 = 0;
          uVar6 = 0;
          if (uVar15 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
            uVar6 = (uVar7 >> 0x10) - 1;
            local_184 = 0;
            auStack_180[0] = local_70;
            auStack_180[1] = uStack_6c;
            auStack_180[2] = local_68;
            auStack_180[3] = local_64 & 0xffff | 0x10000;
            local_188 = 0;
            local_18c = 0;
            local_190 = 0;
            iVar8 = -(uVar6 >> 3 & 0xc);
            local_1c0[4] = local_70;
            uVar9 = *(uint *)((int)local_1c0 + iVar8 + 0x44);
            local_194 = 0;
            local_198 = 0;
            local_19c = 0;
            local_1a0 = 0;
            uVar7 = *(uint *)((int)local_1c0 + iVar8 + 0x48) |
                    *(uint *)((int)local_1c0 + iVar8 + 0x40);
            local_1a4 = auStack_180[3];
            uVar6 = uVar6 & 0x1f;
            local_1ac = uStack_6c;
            local_1a8 = local_68;
            uVar12 = (uVar15 & 0x7f) >> 5;
            bVar16 = (uVar7 | uVar9 | *(uint *)((int)local_1c0 + iVar8 + 0x4c)) << uVar6 != 0;
            bVar3 = ((uVar9 | uVar7) >> 1) >> (uVar6 ^ 0x1f) != 0;
            uVar15 = uVar15 & 0x1f;
            uVar6 = uVar15 ^ 0x1f;
            iVar8 = (local_1c0[uVar12 + 5] << 1) << uVar6;
            uVar7 = local_1c0[uVar12 + 5] >> uVar15 | (local_1c0[uVar12 + 6] << 1) << uVar6;
            uVar6 = local_1c0[uVar12 + 6] >> uVar15 | (local_1c0[uVar12 + 7] << 1) << uVar6;
            uVar1 = uVar7 >> 0x1c;
            uVar9 = uVar1 | uVar6 << 4;
            uVar6 = (local_1c0[uVar12 + 7] >> uVar15) << 4 | uVar6 >> 0x1c;
            uVar7 = uVar7 & 0xfffffff;
            if (uVar7 < 0x8000001 &&
                (uint)((local_1c0[uVar12 + 4] >> uVar15 != 0 || iVar8 != 0) || (bVar16 || bVar3)) <=
                uVar7 + 0xf8000000) {
              if (((local_1c0[uVar12 + 4] >> uVar15 != 0 || iVar8 != 0) || (bVar16 || bVar3)) ||
                  uVar7 != 0x8000000) goto LAB_0004642c;
              uVar1 = uVar1 & 1;
              bVar16 = CARRY4(uVar1,uVar9);
              uVar9 = uVar1 + uVar9;
            }
            else {
              bVar16 = 0xfffffffe < uVar9;
              uVar9 = uVar9 + 1;
            }
            uVar6 = uVar6 + bVar16;
          }
        }
        else {
          uVar9 = 0;
          uVar6 = 0x7ff00000;
        }
      }
      else {
        uVar9 = uStack_6c >> 0x1c | local_68 << 4;
        uVar6 = (local_64 & 0x7fff) << 4 | local_68 >> 0x1c | 0x7ff80000;
      }
LAB_0004642c:
      a_02.lo._0_4_ = &local_110;
      b_02.lo._4_4_ = local_64;
      b_02.lo._0_4_ = local_68;
      b_02.hi._0_4_ = local_70;
      b_02.hi._4_4_ = uStack_6c;
      a_02.lo._4_4_ = uVar7;
      __multf3(a_02,b_02);
      b_03.lo._4_4_ = uVar13;
      b_03.lo._0_4_ = local_68;
      b_03.hi._0_4_ = 0x1c7709dc;
      b_03.hi._4_4_ = 0xa01b002f;
      a_03.lo._4_4_ = 0x1a01a01;
      a_03.lo._0_4_ = &local_100;
      __multf3(a_03,b_03);
      local_80 = local_100;
      local_78 = uStack_f8;
      local_90 = DAT_000462d0;
      local_88 = DAT_000462d8;
      add_f128(x,(f128)in_q1);
      b_04.lo._4_4_ = uVar13;
      b_04.lo._0_4_ = local_68;
      b_04.hi._0_4_ = 0xf813d2c;
      b_04.hi._4_4_ = 0x11111111;
      a_04.lo._4_4_ = 0x11111111;
      a_04.lo._0_4_ = &local_f0;
      __multf3(a_04,b_04);
      local_80 = local_f0;
      local_78 = uStack_e8;
      local_90 = DAT_00046900;
      local_88 = DAT_00046908;
      add_f128(x,(f128)in_q1);
      b_05.lo._4_4_ = uVar13;
      b_05.lo._0_4_ = local_68;
      b_05.hi._0_4_ = 0x55555558;
      b_05.hi._4_4_ = 0x55555555;
      a_05.lo._4_4_ = 0x55555555;
      a_05.lo._0_4_ = &local_e0;
      a_05.hi._4_4_ = uVar4;
      a_05.hi._0_4_ = iVar10;
      __multf3(a_05,b_05);
      local_80 = local_e0;
      local_78 = uStack_d8;
      local_90 = DAT_00046910;
      local_88 = DAT_00046918;
      add_f128(x,(f128)in_q1);
      dVar18 = (double)CONCAT44(uVar6 | uVar13 & 0x80000000,uVar9);
      dVar18 = DAT_00046938 + dVar18 * DAT_00046930 +
               dVar18 * dVar18 * (DAT_00046928 + dVar18 * DAT_00046920);
      uVar13 = SUB84(dVar18,0);
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
      uVar4 = (uint)((ulonglong)dVar18 >> 0x20) & 0x7fffffff;
      if ((uVar4 - 0x100000 < 0x7fe00000) || (0x7fefffff < uVar4)) {
        uVar2 = (longlong)dVar18 << 0x1c;
        iVar10 = 0;
      }
      else if (uVar13 == 0 && ((ulonglong)dVar18 & 0x7fffffff00000000) == 0) {
        iVar10 = 0;
        uVar2 = 0;
      }
      else {
                    /* Unresolved local var: u32 resultExponent@[???] */
        local_1c0[0] = uVar13;
        local_1c0[1] = uVar4;
        local_1c0[2] = 0;
        iVar10 = LZCOUNT(uVar13) + 0x20;
        local_1c0[3] = 0;
        if (((ulonglong)dVar18 & 0x7fffffff00000000) != 0) {
          iVar10 = LZCOUNT(uVar4);
        }
        uVar4 = iVar10 + 0x31U & 0x1f;
        iVar10 = -(iVar10 + 0x31U >> 3 & 0xc);
        uVar13 = *(uint *)((int)local_1c0 + iVar10);
        uVar2 = (ulonglong)
                (*(int *)((int)local_1c0 + iVar10 + 4) << uVar4 | (uVar13 >> 1) >> (uVar4 ^ 0x1f));
        iVar10 = uVar13 << uVar4;
      }
      a_06.lo._4_4_ = (undefined4)uVar2;
      b_06.lo._4_4_ = local_104;
      b_06.lo._0_4_ = local_108;
      b_06.hi._0_4_ = iVar10;
      b_06.hi._4_4_ = a_06.lo._4_4_;
      a_06.lo._0_4_ = local_d0;
      a_06.hi._4_4_ = local_10c;
      a_06.hi._0_4_ = local_110;
      __multf3(a_06,b_06);
      add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      b_07.lo._4_4_ = local_104;
      b_07.lo._0_4_ = local_108;
      b_07.hi._0_4_ = local_70;
      b_07.hi._4_4_ = uStack_6c;
      a_07.lo._4_4_ = uStack_6c;
      a_07.lo._0_4_ = local_c0;
      a_07.hi._4_4_ = local_10c;
      a_07.hi._0_4_ = local_110;
      __multf3(a_07,b_07);
      add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      b_08.lo._4_4_ = local_104;
      b_08.lo._0_4_ = local_108;
      b_08.hi._0_4_ = local_70;
      b_08.hi._4_4_ = uStack_6c;
      a_08.lo._4_4_ = uStack_6c;
      a_08.lo._0_4_ = local_b0;
      a_08.hi._4_4_ = local_10c;
      a_08.hi._0_4_ = local_110;
      __multf3(a_08,b_08);
      add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      b_09.lo._4_4_ = local_104;
      b_09.lo._0_4_ = local_108;
      b_09.hi._0_4_ = local_70;
      b_09.hi._4_4_ = uStack_6c;
      a_09.lo._4_4_ = uStack_6c;
      a_09.lo._0_4_ = local_a0;
      a_09.hi._4_4_ = local_10c;
      a_09.hi._0_4_ = local_110;
      __multf3(a_09,b_09);
      add_f128(x,(f128)in_q1);
      add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      expFinalize((usize)&local_150,local_64);
      *in_r0 = local_150;
      in_r0[1] = iStack_14c;
      in_r0[2] = iStack_148;
      in_r0[3] = iStack_144;
      return;
    }
    local_90 = DAT_000462b0;
    local_88 = DAT_000462b8;
    add_f128(x,(f128)in_q1);
  }
LAB_00045f54:
  *in_r0 = local_70;
  in_r0[1] = uStack_6c;
  in_r0[2] = local_68;
  in_r0[3] = local_64;
  return;
}

