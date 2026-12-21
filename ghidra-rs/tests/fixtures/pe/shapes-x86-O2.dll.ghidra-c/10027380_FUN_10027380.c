
uint * __cdecl FUN_10027380(uint *param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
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
  bool bVar46;
  bool bVar47;
  undefined1 auVar48 [16];
  uint in_stack_00000014;
  uint in_stack_00000018;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint in_stack_00000028;
  uint in_stack_0000002c;
  uint in_stack_00000030;
  uint local_130;
  uint local_12c;
  uint local_128;
  uint local_124;
  uint local_11c;
  uint local_114;
  uint local_110;
  uint local_10c;
  uint local_f4;
  uint local_f0;
  uint local_d0 [8];
  undefined1 local_b0 [16];
  uint local_a0 [4];
  undefined1 local_90 [16];
  undefined1 local_80 [16];
  uint local_70 [24];
  
  local_110 = 0;
  local_128 = in_stack_00000020 & 0xffff;
  local_124 = in_stack_00000030 & 0xffff;
  uVar43 = (in_stack_00000030 ^ in_stack_00000020) & 0x80000000;
  uVar35 = in_stack_00000030 >> 0x10 & 0x7fff;
  uVar45 = in_stack_00000020 >> 0x10 & 0x7fff;
  auVar48._0_4_ = -(uint)(0x7fff8001 < (int)(uVar35 - 0x7fff ^ 0x80000000));
  auVar48._4_4_ = -(uint)(0x7fff8001 < (int)(uVar35 - 0x7fff ^ 0x80000000));
  auVar48._8_4_ = -(uint)(0x7fff8001 < (int)(uVar45 - 0x7fff ^ 0x80000000));
  auVar48._12_4_ = -(uint)(0x7fff8001 < (int)(uVar45 - 0x7fff ^ 0x80000000));
  iVar2 = movmskpd(in_stack_00000030 >> 0x10,auVar48);
  local_11c = in_stack_00000024;
  local_12c = in_stack_00000018;
  if (iVar2 == 3) {
    local_10c = in_stack_00000014;
    local_130 = in_stack_0000001c;
LAB_10027454:
    uVar37 = local_128 | 0x10000;
    uVar36 = in_stack_0000002c << 0xf | in_stack_00000028 >> 0x11;
    uVar3 = local_124 << 0xf | in_stack_0000002c >> 0x11 | 0x80000000;
    uVar4 = (uint)((ulonglong)uVar3 * (ulonglong)uVar37);
    uVar44 = in_stack_00000028 << 0xf | local_11c >> 0x11;
    uVar18 = (uint)((ulonglong)uVar37 * (ulonglong)uVar44 >> 0x20);
    uVar15 = (uint)((ulonglong)uVar37 * (ulonglong)uVar44);
    uVar19 = (uint)((ulonglong)uVar36 * (ulonglong)local_130 >> 0x20);
    uVar11 = (uint)((ulonglong)uVar36 * (ulonglong)local_130);
    uVar20 = (uint)((ulonglong)uVar3 * (ulonglong)local_12c >> 0x20);
    uVar5 = (uint)((ulonglong)uVar3 * (ulonglong)local_12c);
    uVar6 = uVar5 + uVar15;
    uVar15 = (uint)CARRY4(uVar5,uVar15);
    uVar5 = uVar20 + uVar18;
    uVar21 = uVar5 + uVar15;
    uVar7 = uVar6 + uVar11;
    uVar11 = (uint)CARRY4(uVar6,uVar11);
    uVar22 = uVar21 + uVar19;
    bVar46 = CARRY4(uVar21,uVar19) || CARRY4(uVar22,uVar11);
    uVar22 = uVar22 + uVar11;
    uVar8 = (uint)(CARRY4(uVar20,uVar18) || CARRY4(uVar5,uVar15));
    uVar5 = (uint)bVar46;
    uVar21 = uVar4 + uVar8;
    uVar15 = uVar21 + uVar5;
    local_11c = local_11c << 0xf;
    uVar23 = (uint)((ulonglong)uVar3 * (ulonglong)local_130 >> 0x20);
    uVar19 = (uint)((ulonglong)uVar3 * (ulonglong)local_130);
    uVar24 = (uint)((ulonglong)local_130 * (ulonglong)local_11c >> 0x20);
    uVar11 = (uint)((ulonglong)local_130 * (ulonglong)local_11c);
    uVar25 = (uint)((ulonglong)uVar44 * (ulonglong)local_12c >> 0x20);
    uVar6 = (uint)((ulonglong)uVar44 * (ulonglong)local_12c);
    uVar26 = (uint)((ulonglong)uVar36 * (ulonglong)local_10c >> 0x20);
    uVar20 = (uint)((ulonglong)uVar36 * (ulonglong)local_10c);
    uVar38 = uVar6 + uVar11;
    uVar11 = (uint)CARRY4(uVar6,uVar11);
    uVar18 = uVar25 + uVar24;
    uVar16 = uVar18 + uVar11;
    uVar39 = uVar38 + uVar20;
    uVar6 = (uint)CARRY4(uVar38,uVar20);
    uVar38 = uVar16 + uVar26;
    bVar47 = CARRY4(uVar16,uVar26) || CARRY4(uVar38,uVar6);
    uVar38 = uVar38 + uVar6;
    uVar25 = (uint)(CARRY4(uVar25,uVar24) || CARRY4(uVar18,uVar11));
    local_f4 = (uint)((ulonglong)uVar36 * (ulonglong)uVar37);
    uVar11 = uVar19 + local_f4;
    uVar6 = (uint)CARRY4(uVar19,local_f4);
    local_f0 = (uint)((ulonglong)uVar36 * (ulonglong)uVar37 >> 0x20);
    uVar16 = uVar23 + local_f0;
    uVar9 = uVar16 + uVar6;
    uVar26 = uVar11 + uVar22;
    uVar22 = (uint)CARRY4(uVar11,uVar22);
    uVar24 = uVar9 + uVar15;
    uVar10 = uVar24 + uVar22;
    uVar20 = (uint)CARRY4(uVar25,(uint)bVar47);
    uVar18 = (uint)bVar47;
    uVar19 = uVar7 + uVar25;
    uVar11 = uVar19 + uVar18;
    uVar18 = (uint)(CARRY4(uVar7,uVar25) || CARRY4(uVar19,uVar18));
    uVar19 = uVar20 + uVar26;
    uVar17 = uVar19 + uVar18;
    uVar18 = (uint)(CARRY4(uVar20,uVar26) || CARRY4(uVar19,uVar18));
    uVar40 = uVar10 + uVar18;
    uVar27 = (uint)((ulonglong)uVar37 * (ulonglong)local_11c >> 0x20);
    uVar20 = (uint)((ulonglong)uVar37 * (ulonglong)local_11c);
    uVar28 = (uint)((ulonglong)local_130 * (ulonglong)uVar44 >> 0x20);
    uVar7 = (uint)((ulonglong)local_130 * (ulonglong)uVar44);
    uVar29 = (uint)((ulonglong)uVar36 * (ulonglong)local_12c >> 0x20);
    uVar26 = (uint)((ulonglong)uVar36 * (ulonglong)local_12c);
    uVar30 = (uint)((ulonglong)local_11c * (ulonglong)local_12c >> 0x20);
    uVar19 = (uint)((ulonglong)local_11c * (ulonglong)local_12c);
    uVar31 = (uint)((ulonglong)uVar3 * (ulonglong)local_10c >> 0x20);
    uVar36 = (uint)((ulonglong)uVar3 * (ulonglong)local_10c);
    uVar32 = (uint)((ulonglong)uVar44 * (ulonglong)local_10c >> 0x20);
    uVar25 = (uint)((ulonglong)uVar44 * (ulonglong)local_10c);
    uVar44 = uVar25 + uVar19;
    uVar19 = (uint)CARRY4(uVar25,uVar19);
    uVar25 = uVar32 + uVar30;
    uVar33 = uVar25 + uVar19;
    uVar41 = uVar7 + uVar20;
    uVar20 = (uint)CARRY4(uVar7,uVar20);
    uVar7 = uVar28 + uVar27;
    uVar34 = uVar7 + uVar20;
    uVar42 = uVar41 + uVar36;
    uVar27 = (uint)(CARRY4(uVar28,uVar27) || CARRY4(uVar7,uVar20));
    uVar20 = (uint)CARRY4(uVar41,uVar36);
    uVar7 = uVar34 + uVar31;
    uVar28 = uVar7 + uVar20;
    uVar20 = (uint)(CARRY4(uVar34,uVar31) || CARRY4(uVar7,uVar20));
    uVar36 = uVar27 + uVar20;
    uVar34 = uVar42 + uVar26;
    uVar7 = (uint)CARRY4(uVar42,uVar26);
    uVar26 = uVar28 + uVar29;
    uVar31 = uVar26 + uVar7;
    uVar7 = (uint)(CARRY4(uVar28,uVar29) || CARRY4(uVar26,uVar7));
    uVar26 = uVar36 + uVar7;
    uVar28 = (uint)(CARRY4(uVar32,uVar30) || CARRY4(uVar25,uVar19));
    uVar25 = (uint)CARRY4(uVar27,uVar20) + (uint)CARRY4(uVar36,uVar7);
    uVar29 = uVar33 + uVar39;
    uVar19 = (uint)CARRY4(uVar33,uVar39);
    uVar20 = uVar28 + uVar38;
    uVar36 = uVar20 + uVar19;
    uVar27 = (uint)(CARRY4(uVar28,uVar38) || CARRY4(uVar20,uVar19));
    uVar7 = uVar31 + uVar11;
    uVar11 = (uint)CARRY4(uVar31,uVar11);
    uVar19 = uVar26 + uVar17;
    uVar28 = uVar19 + uVar11;
    uVar11 = (uint)(CARRY4(uVar26,uVar17) || CARRY4(uVar19,uVar11));
    uVar20 = uVar25 + uVar40;
    uVar38 = uVar20 + uVar11;
    uVar19 = uVar7 + uVar27;
    local_128 = uVar19 + CARRY4(uVar36,uVar34);
    uVar26 = (uint)CARRY4(uVar27,(uint)CARRY4(uVar36,uVar34));
    uVar19 = (uint)(CARRY4(uVar7,uVar27) || CARRY4(uVar19,(uint)CARRY4(uVar36,uVar34)));
    uVar7 = uVar26 + uVar28;
    local_12c = uVar7 + uVar19;
    uVar19 = (uint)(CARRY4(uVar26,uVar28) || CARRY4(uVar7,uVar19));
    local_130 = uVar38 + uVar19;
    local_70[3] = (uint)(CARRY4(uVar23,local_f0) || CARRY4(uVar16,uVar6)) +
                  (uint)CARRY4(uVar8,(uint)bVar46) +
                  (int)((ulonglong)uVar3 * (ulonglong)uVar37 >> 0x20) +
                  (uint)(CARRY4(uVar4,uVar8) || CARRY4(uVar21,uVar5)) +
                  (uint)(CARRY4(uVar9,uVar15) || CARRY4(uVar24,uVar22)) +
                  (uint)CARRY4(uVar10,uVar18) +
                  (uint)(CARRY4(uVar25,uVar40) || CARRY4(uVar20,uVar11)) +
                  (uint)CARRY4(uVar38,uVar19);
    uVar15 = (uint)((ulonglong)local_11c * (ulonglong)local_10c >> 0x20);
    local_d0[4] = (uint)((ulonglong)local_11c * (ulonglong)local_10c);
    local_114 = uVar15 + uVar44;
    uVar15 = (uint)CARRY4(uVar15,uVar44);
    local_d0[6] = uVar29 + uVar15;
    local_d0[7] = uVar36 + uVar34 + (uint)CARRY4(uVar29,uVar15);
    iVar2 = local_110 + -0x3fff + uVar35 + uVar45;
    if ((local_70[3] & 0x10000) == 0) {
      local_70[3] = local_70[3] * 2 | local_130 >> 0x1f;
      local_130 = local_130 * 2 | local_12c >> 0x1f;
      local_12c = local_12c * 2 | local_128 >> 0x1f;
      local_128 = local_128 * 2 | local_d0[7] >> 0x1f;
      local_d0[7] = local_d0[7] * 2 | local_d0[6] >> 0x1f;
      local_d0[6] = local_d0[6] * 2 | local_114 >> 0x1f;
      local_114 = local_114 * 2 | local_d0[4] >> 0x1f;
      local_d0[4] = local_d0[4] * 2;
    }
    else {
      iVar2 = iVar2 + 1;
    }
    if (iVar2 < 0x7fff) {
      if (iVar2 < 1) {
        uVar35 = 1 - iVar2;
        if (0x7f < uVar35) {
LAB_10027bf3:
          in_stack_00000014 = 0;
          in_stack_00000018 = 0;
          in_stack_0000001c = 0;
          goto LAB_10027bfc;
        }
        local_70[0] = local_128;
        local_70[1] = local_12c;
        local_80 = (undefined1  [16])0x0;
        local_70[2] = local_130;
        bVar12 = (char)iVar2 - 1;
        iVar2 = (int)(char)-(bVar12 >> 3 & 0xc);
        uVar45 = *(uint *)((int)local_70 + iVar2 + 8);
        uVar15 = *(uint *)((int)local_70 + iVar2 + 4);
        local_b0 = (undefined1  [16])0x0;
        local_d0[5] = local_114;
        uVar19 = (uint)((byte)(uVar35 >> 3) & 0xc);
        uVar11 = *(uint *)((int)local_d0 + uVar19 + 0x18);
        uVar5 = *(uint *)((int)local_d0 + uVar19 + 0x1c);
        uVar6 = *(uint *)((int)local_d0 + uVar19 + 0x14);
        local_a0[1] = local_12c;
        local_a0[0] = local_128;
        local_a0[2] = local_130;
        local_90 = (undefined1  [16])0x0;
        local_a0[3] = local_70[3];
        local_110 = *(uint *)((int)local_a0 + uVar19 + 0xc);
        uVar22 = *(uint *)((int)local_a0 + uVar19 + 8);
        uVar18 = *(uint *)((int)local_a0 + uVar19 + 4);
        local_d0[1] = local_114;
        bVar14 = (byte)uVar35;
        local_114 = uVar6 >> (bVar14 & 0x1f) | uVar11 << 0x20 - (bVar14 & 0x1f) |
                    uVar15 << (bVar12 & 0x1f) |
                    *(uint *)((int)local_70 + iVar2) >> 0x20 - (bVar12 & 0x1f);
        uVar35 = uVar11 >> (bVar14 & 0x1f) | uVar5 << 0x20 - (bVar14 & 0x1f) |
                 uVar45 << (bVar12 & 0x1f) | uVar15 >> 0x20 - (bVar12 & 0x1f);
        local_10c = uVar5 >> (bVar14 & 0x1f) |
                    *(int *)((int)local_70 + iVar2 + 0xc) << (bVar12 & 0x1f) |
                    uVar45 >> 0x20 - (bVar12 & 0x1f);
        local_d0[0] = local_d0[4];
        local_d0[2] = local_d0[6];
        local_d0[3] = local_d0[7];
        local_128 = *(uint *)((int)local_a0 + uVar19) >> (bVar14 & 0x1f) |
                    uVar18 << 0x20 - (bVar14 & 0x1f);
        local_130 = uVar22 >> (bVar14 & 0x1f) | local_110 << 0x20 - (bVar14 & 0x1f);
        local_12c = uVar18 >> (bVar14 & 0x1f) | uVar22 << 0x20 - (bVar14 & 0x1f);
        local_110 = local_110 >> (bVar14 & 0x1f);
        uVar45 = *(uint *)((int)local_d0 + iVar2) | *(uint *)((int)local_d0 + iVar2 + 8) |
                 *(uint *)((int)local_d0 + iVar2 + 4);
        local_d0[4] = (uint)((*(uint *)((int)local_d0 + iVar2 + 0xc) | uVar45) << (bVar12 & 0x1f) !=
                             0 || uVar45 >> 0x20 - (bVar12 & 0x1f) != 0) |
                      *(uint *)((int)local_d0 + uVar19 + 0x10) >> (bVar14 & 0x1f) |
                      uVar6 << 0x20 - (bVar14 & 0x1f) |
                      *(uint *)((int)local_70 + iVar2) << (bVar12 & 0x1f);
      }
      else {
        local_110 = iVar2 << 0x10 | local_70[3] & 0xffff;
        uVar35 = local_d0[6];
        local_10c = local_d0[7];
      }
      uVar45 = (uint)(0x80000000 < local_10c ||
                     0x80000000 - local_10c <
                     (uint)(uVar35 != 0 ||
                           -uVar35 < (uint)(local_114 != 0 || -local_114 < (uint)(local_d0[4] != 0))
                           ));
      uVar5 = local_128 + uVar45;
      uVar15 = (uint)CARRY4(local_128,uVar45);
      uVar45 = local_12c + uVar15;
      uVar15 = (uint)CARRY4(local_12c,uVar15);
      uVar11 = local_130 + uVar15;
      uVar35 = ((local_10c == 0x80000000 && local_114 == 0) && (local_d0[4] == 0 && uVar35 == 0)) &
               uVar5;
      in_stack_00000014 = uVar35 + uVar5;
      uVar35 = (uint)CARRY4(uVar35,uVar5);
      in_stack_00000018 = uVar45 + uVar35;
      uVar35 = (uint)CARRY4(uVar45,uVar35);
      in_stack_0000001c = uVar11 + uVar35;
      uVar43 = local_110 + CARRY4(local_130,uVar15) + (uint)CARRY4(uVar11,uVar35) | uVar43;
      goto LAB_10027bfc;
    }
LAB_1002774d:
    uVar43 = uVar43 | 0x7fff0000;
LAB_10027755:
    in_stack_00000014 = 0;
    in_stack_00000018 = 0;
    in_stack_0000001c = 0;
  }
  else {
    uVar15 = in_stack_00000020 & 0x7fffffff;
    if (0x7ffeffff < uVar15 &&
        (uint)(in_stack_0000001c < (in_stack_00000018 < (in_stack_00000014 == 0))) <=
        uVar15 + 0x80010000) {
      uVar43 = in_stack_00000020 | 0x8000;
      goto LAB_10027bfc;
    }
    uVar11 = in_stack_00000030 & 0x7fffffff;
    if (0x7ffeffff < uVar11 &&
        (uint)(in_stack_0000002c < (in_stack_00000028 < (in_stack_00000024 == 0))) <=
        uVar11 + 0x80010000) {
      uVar43 = in_stack_00000030 | 0x8000;
      in_stack_0000001c = in_stack_0000002c;
      in_stack_00000014 = in_stack_00000024;
      in_stack_00000018 = in_stack_00000028;
      goto LAB_10027bfc;
    }
    if ((uVar15 == 0x7fff0000 && in_stack_00000018 == 0) &&
        (in_stack_00000014 == 0 && in_stack_0000001c == 0)) {
      if ((uVar11 == 0 && in_stack_00000028 == 0) &&
          (in_stack_00000024 == 0 && in_stack_0000002c == 0)) {
        uVar43 = 0x7fff8000;
        goto LAB_10027bf3;
      }
      uVar43 = uVar43 | 0x7fff0000;
    }
    else {
      if ((uVar11 == 0x7fff0000 && in_stack_00000028 == 0) &&
          (in_stack_00000024 == 0 && in_stack_0000002c == 0)) {
        if ((in_stack_00000014 != 0 || in_stack_0000001c != 0) ||
            (uVar15 != 0 || in_stack_00000018 != 0)) goto LAB_1002774d;
        uVar43 = 0x7fff8000;
        goto LAB_10027755;
      }
      if (((in_stack_00000014 != 0 || in_stack_0000001c != 0) ||
           (in_stack_00000018 != 0 || uVar15 != 0)) &&
         ((in_stack_00000028 != 0 || uVar11 != 0) ||
          (in_stack_00000024 != 0 || in_stack_0000002c != 0))) {
        if (uVar15 < 0x10000) {
          local_70[0xc] = 0;
          local_70[0xd] = 0;
          local_70[0xe] = 0;
          local_70[0xf] = 0;
          iVar2 = 0x1f;
          if (in_stack_0000001c != 0) {
            for (; in_stack_0000001c >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          iVar1 = 0x1f;
          if (local_128 != 0) {
            for (; local_128 >> iVar1 == 0; iVar1 = iVar1 + -1) {
            }
          }
          local_70[0x13] = local_128;
          bVar12 = (byte)iVar2 ^ 0x1f | 0x20;
          if (local_128 != 0) {
            bVar12 = (byte)iVar1 ^ 0x1f;
          }
          iVar2 = 0x1f;
          if (in_stack_00000014 != 0) {
            for (; in_stack_00000014 >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          bVar14 = 0x3f;
          if (in_stack_00000014 != 0) {
            bVar14 = (byte)iVar2;
          }
          iVar2 = 0x1f;
          if (in_stack_00000018 != 0) {
            for (; in_stack_00000018 >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          bVar13 = (byte)iVar2 ^ 0x1f;
          if (in_stack_00000018 == 0) {
            bVar13 = (bVar14 ^ 0x1f) + 0x20;
          }
          bVar14 = bVar13 + 0x40;
          if (in_stack_0000001c != 0 || local_128 != 0) {
            bVar14 = bVar12;
          }
          bVar14 = bVar14 - 0xf;
          iVar2 = (int)(char)-(bVar14 >> 3 & 0xc);
          uVar15 = *(uint *)((int)local_70 + iVar2 + 0x48);
          local_110 = 1 - (uint)bVar14;
          local_128 = *(int *)((int)local_70 + iVar2 + 0x4c) << (bVar14 & 0x1f) |
                      uVar15 >> 0x20 - (bVar14 & 0x1f);
          uVar5 = *(uint *)((int)local_70 + iVar2 + 0x40);
          uVar6 = *(uint *)((int)local_70 + iVar2 + 0x44);
          in_stack_0000001c = uVar15 << (bVar14 & 0x1f) | uVar6 >> 0x20 - (bVar14 & 0x1f);
          local_12c = uVar6 << (bVar14 & 0x1f) | uVar5 >> 0x20 - (bVar14 & 0x1f);
          in_stack_00000014 = uVar5 << (bVar14 & 0x1f);
        }
        else {
          local_110 = 0;
        }
        local_10c = in_stack_00000014;
        if (uVar11 < 0x10000) {
          iVar2 = 0x1f;
          if (in_stack_0000002c != 0) {
            for (; in_stack_0000002c >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          local_70[4] = 0;
          local_70[5] = 0;
          local_70[6] = 0;
          local_70[7] = 0;
          iVar1 = 0x1f;
          if (local_124 != 0) {
            for (; local_124 >> iVar1 == 0; iVar1 = iVar1 + -1) {
            }
          }
          local_70[0xb] = local_124;
          bVar12 = (byte)iVar2 ^ 0x1f | 0x20;
          if (local_124 != 0) {
            bVar12 = (byte)iVar1 ^ 0x1f;
          }
          iVar2 = 0x1f;
          if (in_stack_00000024 != 0) {
            for (; in_stack_00000024 >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          bVar14 = 0x3f;
          if (in_stack_00000024 != 0) {
            bVar14 = (byte)iVar2;
          }
          iVar2 = 0x1f;
          if (in_stack_00000028 != 0) {
            for (; in_stack_00000028 >> iVar2 == 0; iVar2 = iVar2 + -1) {
            }
          }
          bVar13 = (byte)iVar2 ^ 0x1f;
          if (in_stack_00000028 == 0) {
            bVar13 = (bVar14 ^ 0x1f) + 0x20;
          }
          bVar14 = bVar13 + 0x40;
          if (in_stack_0000002c != 0 || local_124 != 0) {
            bVar14 = bVar12;
          }
          bVar14 = bVar14 - 0xf;
          iVar2 = (int)(char)-(bVar14 >> 3 & 0xc);
          uVar15 = *(uint *)((int)local_70 + iVar2 + 0x28);
          local_124 = *(int *)((int)local_70 + iVar2 + 0x2c) << (bVar14 & 0x1f) |
                      uVar15 >> 0x20 - (bVar14 & 0x1f);
          uVar11 = *(uint *)((int)local_70 + iVar2 + 0x24);
          local_11c = *(uint *)((int)local_70 + iVar2 + 0x20);
          local_110 = (local_110 - bVar14) + 1;
          in_stack_0000002c = uVar15 << (bVar14 & 0x1f) | uVar11 >> 0x20 - (bVar14 & 0x1f);
          in_stack_00000028 = uVar11 << (bVar14 & 0x1f) | local_11c >> 0x20 - (bVar14 & 0x1f);
          local_11c = local_11c << (bVar14 & 0x1f);
          local_130 = in_stack_0000001c;
        }
        else {
          local_130 = in_stack_0000001c;
        }
        goto LAB_10027454;
      }
    }
    in_stack_00000014 = 0;
    in_stack_00000018 = 0;
    in_stack_0000001c = 0;
  }
LAB_10027bfc:
  *param_1 = in_stack_00000014;
  param_1[1] = in_stack_00000018;
  param_1[2] = in_stack_0000001c;
  param_1[3] = uVar43;
  return param_1;
}

