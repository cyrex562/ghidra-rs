
void FUN_0041f15c(undefined8 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  undefined8 *puVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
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
  bool bVar32;
  bool bVar33;
  bool bVar34;
  bool bVar35;
  bool bVar36;
  bool bVar37;
  byte in_Q;
  uint in_cpsr;
  uint uVar38;
  undefined8 uVar39;
  uint local_11c;
  uint local_10c;
  uint local_108;
  uint local_104;
  uint local_100;
  uint local_fc;
  uint local_e8 [7];
  uint uStack_cc;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 local_c0;
  undefined4 uStack_bc;
  uint local_b8;
  uint uStack_b4;
  uint local_b0;
  uint local_ac;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 local_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 local_90;
  undefined4 uStack_8c;
  uint local_88 [20];
  undefined8 local_38;
  uint local_30;
  uint uStack_2c;
  
  uVar7 = 0x7fff;
  uVar13 = (param_6 & 0x7fffffff) >> 0x10;
  local_88[0xb] = param_10 & 0xffff;
  uStack_2c = (param_10 ^ param_6) & 0x80000000;
  uVar17 = (param_10 & 0x7fffffff) >> 0x10;
  bVar32 = 0xffff8001 < uVar13 - 0x7fff;
  local_10c = param_8;
  local_108 = param_6 & 0xffff;
  local_104 = 0;
  if (bVar32) {
    uVar7 = uVar17 - 0x7fff;
  }
  if (bVar32 && 0xffff8001 < uVar7) {
    local_11c = param_5;
    local_100 = param_4;
    local_fc = param_3;
LAB_0041f1fa:
    uVar8 = local_10c << 0xf | param_7 >> 0x11;
    local_108 = local_108 | 0x10000;
    uVar1 = (ulonglong)local_108 * (ulonglong)uVar8;
    uVar16 = (uint)(uVar1 >> 0x20);
    uVar14 = local_88[0xb] << 0xf | param_9 >> 0x11 | 0x80000000;
    uVar18 = local_10c >> 0x11 | param_9 << 0xf;
    uVar7 = (uint)((ulonglong)uVar14 * (ulonglong)local_100 >> 0x20);
    lVar4 = (ulonglong)uVar14 * (ulonglong)local_100 +
            ((ulonglong)uVar16 << 0x20 | uVar1 & 0xffffffff);
    uVar27 = (uint)((ulonglong)lVar4 >> 0x20);
    lVar2 = (ulonglong)uVar18 * (ulonglong)local_11c;
    uVar11 = (uint)((ulonglong)lVar2 >> 0x20);
    uVar7 = (uint)(CARRY4(uVar7,uVar16) ||
                  CARRY4(uVar7 + uVar16,
                         (uint)CARRY4((uint)uVar1,(uint)((ulonglong)uVar14 * (ulonglong)local_100)))
                  );
    uVar28 = (uint)(lVar4 + lVar2);
    bVar33 = CARRY4(uVar11,uVar27) || CARRY4(uVar11 + uVar27,(uint)CARRY4((uint)lVar4,(uint)lVar2));
    uVar25 = (uint)((ulonglong)(lVar4 + lVar2) >> 0x20);
    uVar38 = in_cpsr | (uint)(byte)(bVar33 << 2 | in_Q) << 0x1b;
    bVar32 = (uVar38 >> 0x1d & 1) != 0;
    uVar23 = (uint)((ulonglong)uVar14 * (ulonglong)local_108);
    uVar29 = uVar23 + uVar7 + bVar32;
    uVar19 = (uint)((ulonglong)uVar18 * (ulonglong)local_108 >> 0x20);
    uVar1 = (ulonglong)uVar14 * (ulonglong)local_11c;
    uVar9 = (uint)(uVar1 >> 0x20);
    lVar4 = (ulonglong)uVar18 * (ulonglong)local_108 +
            ((ulonglong)uVar9 << 0x20 | uVar1 & 0xffffffff);
    uVar24 = (uint)((ulonglong)lVar4 >> 0x20);
    lVar2 = lVar4 + CONCAT44(uVar29,uVar25);
    uVar16 = (uint)lVar2;
    uVar21 = (uint)((ulonglong)lVar2 >> 0x20);
    uVar20 = param_7 << 0xf;
    uVar22 = (uint)((ulonglong)local_11c * (ulonglong)uVar20 >> 0x20);
    uVar3 = (ulonglong)uVar8 * (ulonglong)local_100;
    uVar27 = (uint)(uVar3 >> 0x20);
    lVar5 = (ulonglong)local_11c * (ulonglong)uVar20 +
            ((ulonglong)uVar27 << 0x20 | uVar3 & 0xffffffff);
    uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
    uVar27 = (uint)(CARRY4(uVar27,uVar22) ||
                   CARRY4(uVar27 + uVar22,
                          (uint)CARRY4((uint)((ulonglong)local_11c * (ulonglong)uVar20),(uint)uVar3)
                         ));
    lVar2 = (ulonglong)uVar18 * (ulonglong)local_fc;
    uVar22 = (uint)((ulonglong)lVar2 >> 0x20);
    lVar6 = lVar5 + lVar2;
    bVar34 = CARRY4(uVar11,uVar22) || CARRY4(uVar11 + uVar22,(uint)CARRY4((uint)lVar5,(uint)lVar2));
    uVar22 = (uint)((ulonglong)lVar6 >> 0x20);
    uVar11 = (uint)CARRY4(uVar27,(uint)bVar34);
    bVar34 = (uVar38 & 0x20000000) != 0 || bVar34;
    bVar35 = CARRY4(uVar28,uVar27) || CARRY4(uVar28 + uVar27,(uint)bVar34);
    uVar28 = uVar28 + uVar27 + bVar34;
    bVar34 = CARRY4(uVar16,uVar11) || CARRY4(uVar16 + uVar11,(uint)bVar35);
    uVar11 = uVar16 + uVar11 + (uint)bVar35;
    lVar2 = (ulonglong)uVar14 * (ulonglong)local_fc;
    uVar26 = (uint)((ulonglong)lVar2 >> 0x20);
    uVar16 = uVar21 + bVar34;
    uVar3 = (ulonglong)local_11c * (ulonglong)uVar8;
    uVar27 = (uint)(uVar3 >> 0x20);
    lVar5 = (ulonglong)local_108 * (ulonglong)uVar20 +
            ((ulonglong)uVar27 << 0x20 | uVar3 & 0xffffffff);
    uVar38 = (uint)((ulonglong)lVar5 >> 0x20);
    uVar30 = (uint)((ulonglong)local_108 * (ulonglong)uVar20 >> 0x20);
    uVar27 = (uint)(CARRY4(uVar30,uVar27) ||
                   CARRY4(uVar30 + uVar27,
                          (uint)CARRY4((uint)uVar3,(uint)((ulonglong)local_108 * (ulonglong)uVar20))
                         ));
    bVar35 = CARRY4(uVar38,uVar26) || CARRY4(uVar38 + uVar26,(uint)CARRY4((uint)lVar5,(uint)lVar2));
    uVar38 = (uint)((ulonglong)(lVar5 + lVar2) >> 0x20);
    uVar31 = uVar27 + bVar35;
    uVar26 = (uint)((ulonglong)uVar18 * (ulonglong)local_100 >> 0x20);
    bVar36 = CARRY4(uVar38,uVar26) ||
             CARRY4(uVar38 + uVar26,
                    (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)local_100),
                                 (uint)(lVar5 + lVar2)));
    lVar2 = (ulonglong)uVar18 * (ulonglong)local_100 + lVar2 + lVar5;
    uVar38 = (uint)lVar2;
    uVar26 = (uint)((ulonglong)lVar2 >> 0x20);
    uVar30 = uVar31 + bVar36;
    uVar31 = (uint)CARRY4(uVar27,(uint)bVar35) + (uint)CARRY4(uVar31,(uint)bVar36);
    local_88[0] = uVar28 + uVar26;
    bVar35 = CARRY4(uVar11,uVar30) || CARRY4(uVar11 + uVar30,(uint)CARRY4(uVar28,uVar26));
    uVar28 = uVar11 + uVar30 + (uint)CARRY4(uVar28,uVar26);
    uVar3 = (ulonglong)uVar8 * (ulonglong)local_fc;
    uVar27 = (uint)(uVar3 >> 0x20);
    uVar30 = uVar16 + uVar31 + bVar35;
    uVar26 = (uint)((ulonglong)uVar20 * (ulonglong)local_100 >> 0x20);
    lVar2 = (ulonglong)uVar20 * (ulonglong)local_100 +
            ((ulonglong)uVar27 << 0x20 | uVar3 & 0xffffffff);
    uVar8 = (uint)lVar2;
    uVar11 = (uint)((ulonglong)lVar2 >> 0x20);
    bVar36 = CARRY4(uVar27,uVar26) ||
             CARRY4(uVar27 + uVar26,
                    (uint)CARRY4((uint)((ulonglong)uVar20 * (ulonglong)local_100),(uint)uVar3));
    uVar27 = (uint)bVar36;
    lVar2 = lVar6 + (ulonglong)CONCAT14(bVar36,uVar11);
    uVar26 = (uint)lVar2;
    local_e8[3] = (uint)((ulonglong)lVar2 >> 0x20);
    uVar27 = (uint)(CARRY4(uVar27,uVar22) ||
                   CARRY4(uVar27 + uVar22,(uint)CARRY4((uint)lVar6,uVar11)));
    uVar11 = (uint)CARRY4(uVar27,(uint)CARRY4(local_e8[3],uVar38));
    bVar36 = CARRY4(local_88[0],uVar27) ||
             CARRY4(local_88[0] + uVar27,(uint)CARRY4(local_e8[3],uVar38));
    local_88[0] = local_88[0] + uVar27 + CARRY4(local_e8[3],uVar38);
    bVar37 = CARRY4(uVar28,uVar11) || CARRY4(uVar28 + uVar11,(uint)bVar36);
    local_88[1] = uVar28 + uVar11 + (uint)bVar36;
    local_88[2] = uVar30 + bVar37;
    local_88[3] = (uint)CARRY4(uVar7,(uint)bVar33) +
                  (int)((ulonglong)uVar14 * (ulonglong)local_108 >> 0x20) +
                  (uint)(CARRY4(uVar23,uVar7) || CARRY4(uVar23 + uVar7,(uint)bVar32)) +
                  (uint)(CARRY4(uVar9,uVar19) ||
                        CARRY4(uVar9 + uVar19,
                               (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)local_108),
                                            (uint)uVar1))) +
                  (uint)(CARRY4(uVar29,uVar24) ||
                        CARRY4(uVar29 + uVar24,(uint)CARRY4((uint)lVar4,uVar25))) +
                  (uint)CARRY4(uVar21,(uint)bVar34) +
                  (uint)(CARRY4(uVar16,uVar31) || CARRY4(uVar16 + uVar31,(uint)bVar35)) +
                  (uint)CARRY4(uVar30,(uint)bVar37);
    local_e8[0] = (uint)((ulonglong)uVar20 * (ulonglong)local_fc);
    uVar7 = (uint)((ulonglong)uVar20 * (ulonglong)local_fc >> 0x20);
    local_100 = uVar7 + uVar8;
    local_fc = uVar26 + CARRY4(uVar7,uVar8);
    local_e8[3] = local_e8[3] + uVar38 + CARRY4(uVar26,(uint)CARRY4(uVar7,uVar8));
    iVar12 = uVar17 + uVar13 + local_104;
    iVar15 = iVar12 + -0x3fff;
    if ((int)(local_88[3] * 0x8000) < 0) {
      iVar15 = iVar12 + -0x3ffe;
      if (iVar15 < 0x7fff) goto LAB_0041f41e;
    }
    else {
      uVar7 = local_e8[0] >> 0x1f;
      local_e8[0] = local_e8[0] << 1;
      uVar13 = local_88[0] >> 0x1f;
      uVar17 = local_100 >> 0x1f;
      local_88[0] = local_88[0] * 2 | local_e8[3] >> 0x1f;
      local_88[3] = local_88[3] * 2 | local_88[2] >> 0x1f;
      local_88[2] = local_88[2] * 2 | local_88[1] >> 0x1f;
      local_88[1] = local_88[1] * 2 | uVar13;
      local_e8[3] = local_e8[3] * 2 | local_fc >> 0x1f;
      local_100 = local_100 * 2 | uVar7;
      local_fc = local_fc * 2 | uVar17;
      if (iVar15 < 0x7fff) {
LAB_0041f41e:
        if (iVar15 < 1) {
          uVar7 = 1 - iVar15;
          if (0x7f < uVar7) {
            param_5 = 0;
            local_38._0_4_ = 0;
            local_38._4_4_ = 0;
            goto LAB_0041f70a;
          }
          local_c0 = 0;
          uStack_bc = 0;
          local_c8 = 0;
          uStack_c4 = 0;
          local_e8[4] = local_e8[0];
          local_e8[1] = local_100;
          local_90 = 0;
          uStack_8c = 0;
          local_98 = 0;
          uStack_94 = 0;
          local_e8[5] = local_100;
          local_e8[2] = local_fc;
          local_a0 = 0;
          uStack_9c = 0;
          local_a8 = 0;
          uStack_a4 = 0;
          local_b8 = local_88[0];
          uStack_b4 = local_88[1];
          local_b0 = local_88[2];
          local_e8[6] = local_fc;
          uStack_cc = local_e8[3];
          uVar16 = iVar15 - 1U >> 3 & 0xc;
          uVar22 = (uVar7 & 0x7f) >> 5;
          iVar12 = -uVar16;
          uVar7 = uVar7 & 0x1f;
          uVar11 = *(uint *)((int)local_e8 + iVar12 + 4);
          uVar17 = *(uint *)((int)local_e8 + iVar12 + 8) | *(uint *)((int)local_e8 + iVar12);
          local_ac = local_88[3];
          uVar21 = iVar15 - 1U & 0x1f;
          uVar13 = uVar21 ^ 0x1f;
          uVar27 = uVar7 ^ 0x1f;
          iVar15 = -uVar16;
          uVar16 = *(uint *)((int)local_e8 + iVar15 + 0x60);
          uVar28 = *(uint *)((int)local_e8 + iVar15 + 100);
          uVar38 = *(uint *)((int)local_e8 + iVar15 + 0x68);
          local_e8[0] = uVar16 << uVar21 |
                        (local_e8[uVar22 + 5] << 1) << uVar27 | local_e8[uVar22 + 4] >> uVar7 |
                        (uint)((*(uint *)((int)local_e8 + iVar12 + 0xc) | uVar11 | uVar17) << uVar21
                               != 0 || ((uVar11 | uVar17) >> 1) >> uVar13 != 0);
          local_fc = uVar38 << uVar21 | (uVar28 >> 1) >> uVar13 |
                     (local_e8[uVar22 + 7] << 1) << uVar27 | local_e8[uVar22 + 6] >> uVar7;
          local_100 = uVar28 << uVar21 | (uVar16 >> 1) >> uVar13 |
                      local_e8[uVar22 + 5] >> uVar7 | (local_e8[uVar22 + 6] << 1) << uVar27;
          local_88[2] = (local_e8[uVar22 + 0xf] << 1) << uVar27 | local_e8[uVar22 + 0xe] >> uVar7;
          local_88[1] = local_e8[uVar22 + 0xd] >> uVar7 | (local_e8[uVar22 + 0xe] << 1) << uVar27;
          local_88[0] = local_e8[uVar22 + 0xc] >> uVar7 | (local_e8[uVar22 + 0xd] << 1) << uVar27;
          local_104 = *(int *)((int)local_e8 + iVar15 + 0x6c) << uVar21 | (uVar38 >> 1) >> uVar13 |
                      local_e8[uVar22 + 7] >> uVar7;
          uVar7 = local_e8[uVar22 + 0xf] >> uVar7;
        }
        else {
          uVar7 = local_88[3] & 0xffff | iVar15 << 0x10;
          local_104 = local_e8[3];
        }
        bVar32 = CARRY4(local_88[1],(uint)(0xfffffffe < local_88[0]));
        uVar11 = local_88[0] + 1;
        uVar13 = local_88[1] + (0xfffffffe < local_88[0]);
        uVar17 = local_88[2] + bVar32;
        uVar27 = uVar7 + CARRY4(local_88[2],(uint)bVar32);
        if (local_104 < 0x80000000 ||
            0x80000000 - local_104 <
            (uint)(-local_fc < (uint)(-local_100 < (uint)(local_e8[0] == 0)))) {
          uVar11 = local_88[0];
          uVar13 = local_88[1];
          uVar17 = local_88[2];
          uVar27 = uVar7;
        }
        uVar7 = uVar11 & 1;
        bVar32 = CARRY4(uVar13,(uint)CARRY4(uVar11,uVar7));
        bVar34 = local_e8[0] != 0;
        bVar33 = local_fc != 0;
        bVar35 = local_104 != 0x80000000;
        bVar36 = local_100 != 0;
        local_38._0_4_ = uVar11 + uVar7;
        if ((bVar34 || bVar33) || (bVar35 || bVar36)) {
          local_38._0_4_ = uVar11;
        }
        local_38._4_4_ = uVar13 + CARRY4(uVar11,uVar7);
        if ((bVar34 || bVar33) || (bVar35 || bVar36)) {
          local_38._4_4_ = uVar13;
        }
        uVar7 = uVar27 + CARRY4(uVar17,(uint)bVar32);
        param_5 = uVar17 + bVar32;
        if ((bVar34 || bVar33) || (bVar35 || bVar36)) {
          uVar7 = uVar27;
          param_5 = uVar17;
        }
        uStack_2c = uStack_2c | uVar7;
        goto LAB_0041f70a;
      }
    }
    param_5 = 0;
    local_38._0_4_ = 0;
    local_38._4_4_ = 0;
    uStack_2c = uStack_2c | 0x7fff0000;
  }
  else {
    uVar7 = param_6 & 0x7fffffff;
    if (uVar7 < 0x7fff0000 ||
        0x7fff0000 - uVar7 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
      uVar27 = param_10 & 0x7fffffff;
      if (uVar27 < 0x7fff0000 ||
          0x7fff0000 - uVar27 < (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0)))) {
        if ((uVar7 == 0x7fff0000 && param_4 == 0) && (param_3 == 0 && param_5 == 0)) {
          if ((param_8 == 0 && uVar27 == 0) && (param_7 == 0 && param_9 == 0)) {
LAB_0041f4c4:
            puVar10 = &DAT_0042dfe0;
            goto LAB_0041f70e;
          }
        }
        else {
          local_11c = param_5;
          if ((uVar27 != 0x7fff0000 || param_8 != 0) || (param_9 != 0 || param_7 != 0)) {
            bVar32 = (param_4 != 0 || uVar7 != 0) || (param_3 != 0 || param_5 != 0);
            uVar11 = 0;
            if (bVar32) {
              uVar11 = param_8 | uVar27;
            }
            if (bVar32 && (uVar11 != 0 || (param_9 != 0 || param_7 != 0))) {
              local_104 = 0;
              if (uVar7 < 0x10000) {
                local_88[0xe] = 0;
                local_88[0xf] = 0;
                iVar15 = LZCOUNT(param_3) + 0x20;
                local_88[0xc] = 0;
                local_88[0xd] = 0;
                local_88[0x10] = param_3;
                local_88[0x11] = param_4;
                iVar12 = LZCOUNT(param_5) + 0x20;
                local_88[0x12] = param_5;
                local_88[0x13] = local_108;
                if (local_108 != 0) {
                  iVar12 = LZCOUNT(local_108);
                }
                if (param_4 != 0) {
                  iVar15 = LZCOUNT(param_4);
                }
                if (local_108 == 0 && param_5 == 0) {
                  iVar12 = iVar15 + 0x40;
                }
                uVar11 = iVar12 - 0xf;
                uVar7 = uVar11 & 0x1f;
                iVar12 = -(uVar11 >> 3 & 0xc);
                uVar21 = *(uint *)((int)local_e8 + iVar12 + 0xa8);
                uVar28 = *(uint *)((int)local_e8 + iVar12 + 0xa0);
                uVar22 = *(uint *)((int)local_e8 + iVar12 + 0xa4);
                uVar16 = uVar7 ^ 0x1f;
                local_108 = *(int *)((int)local_e8 + iVar12 + 0xac) << uVar7 |
                            (uVar21 >> 1) >> uVar16;
                local_11c = uVar21 << uVar7 | (uVar22 >> 1) >> uVar16;
                param_3 = uVar28 << uVar7;
                param_4 = uVar22 << uVar7 | (uVar28 >> 1) >> uVar16;
                local_104 = 1 - (uVar11 & 0xff);
              }
              if (uVar27 < 0x10000) {
                local_88[6] = 0;
                local_88[7] = 0;
                local_88[4] = 0;
                local_88[5] = 0;
                local_88[8] = param_7;
                iVar12 = LZCOUNT(param_9) + 0x20;
                local_88[9] = param_8;
                local_88[10] = param_9;
                if (local_88[0xb] != 0) {
                  iVar12 = LZCOUNT(local_88[0xb]);
                }
                iVar15 = LZCOUNT(param_7) + 0x20;
                if (param_8 != 0) {
                  iVar15 = LZCOUNT(param_8);
                }
                if (param_9 == 0 && local_88[0xb] == 0) {
                  iVar12 = iVar15 + 0x40;
                }
                uVar7 = iVar12 - 0xf;
                uVar11 = uVar7 & 0x1f;
                uVar27 = uVar11 ^ 0x1f;
                iVar12 = -(uVar7 >> 3 & 0xc);
                uVar16 = *(uint *)((int)local_e8 + iVar12 + 0x88);
                uVar21 = *(uint *)((int)local_e8 + iVar12 + 0x80);
                uVar22 = *(uint *)((int)local_e8 + iVar12 + 0x84);
                local_104 = (local_104 - (uVar7 & 0xff)) + 1;
                local_88[0xb] =
                     *(int *)((int)local_e8 + iVar12 + 0x8c) << uVar11 | (uVar16 >> 1) >> uVar27;
                param_9 = uVar16 << uVar11 | (uVar22 >> 1) >> uVar27;
                local_10c = uVar22 << uVar11 | (uVar21 >> 1) >> uVar27;
                param_7 = uVar21 << uVar11;
                local_100 = param_4;
                local_fc = param_3;
              }
              else {
                local_100 = param_4;
                local_fc = param_3;
              }
              goto LAB_0041f1fa;
            }
            param_5 = 0;
            local_38._0_4_ = 0;
            local_38._4_4_ = 0;
            goto LAB_0041f70a;
          }
          if ((param_4 == 0 && uVar7 == 0) && (param_3 == 0 && param_5 == 0)) goto LAB_0041f4c4;
        }
        param_5 = 0;
        uStack_2c = uStack_2c | 0x7fff0000;
        local_38._0_4_ = 0;
        local_38._4_4_ = 0;
      }
      else {
        local_38._0_4_ = param_7;
        local_38._4_4_ = param_8;
        uStack_2c = param_10 | 0x8000;
        param_5 = param_9;
      }
    }
    else {
      local_38._0_4_ = param_3;
      local_38._4_4_ = param_4;
      uStack_2c = param_6 | 0x8000;
    }
  }
LAB_0041f70a:
  puVar10 = &local_38;
  local_30 = param_5;
LAB_0041f70e:
  uVar39 = puVar10[1];
  *param_1 = *puVar10;
  param_1[1] = uVar39;
  return;
}

