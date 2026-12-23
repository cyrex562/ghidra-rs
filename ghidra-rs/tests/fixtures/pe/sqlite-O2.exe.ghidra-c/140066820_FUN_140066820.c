
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140066820(undefined **param_1,int *param_2,byte *param_3,ulonglong *param_4,uint param_5,
                  longlong *param_6)

{
  undefined2 uVar1;
  undefined2 uVar2;
  undefined2 uVar3;
  undefined2 uVar4;
  ushort uVar5;
  byte bVar6;
  char cVar7;
  byte bVar8;
  ushort uVar9;
  undefined2 uVar10;
  undefined2 uVar11;
  undefined *puVar12;
  ulonglong *puVar13;
  undefined *puVar14;
  longlong *plVar15;
  undefined **ppuVar16;
  short sVar17;
  int iVar18;
  int iVar19;
  undefined4 uVar20;
  int iVar21;
  longlong *plVar22;
  longlong *plVar23;
  undefined8 uVar24;
  ulonglong uVar25;
  longlong lVar26;
  undefined1 *puVar27;
  int *piVar28;
  undefined **ppuVar29;
  uint uVar30;
  int *piVar31;
  uint *puVar32;
  byte *pbVar33;
  undefined8 *puVar34;
  ulonglong uVar35;
  byte *pbVar36;
  undefined4 *puVar37;
  longlong lVar38;
  uint uVar39;
  uint uVar40;
  ulonglong uVar41;
  bool bVar42;
  int iVar43;
  int iVar44;
  undefined1 auVar45 [16];
  int iVar46;
  int iVar48;
  int iVar49;
  undefined1 auVar47 [16];
  int iVar50;
  undefined1 auVar52 [16];
  undefined1 auVar51 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  undefined1 auVar56 [16];
  undefined1 auVar55 [16];
  undefined1 auVar57 [16];
  undefined1 auVar58 [16];
  undefined1 auVar59 [16];
  undefined1 auVar62 [16];
  undefined1 auVar61 [16];
  undefined1 auVar60 [16];
  undefined1 auVar63 [16];
  undefined1 auVar64 [16];
  undefined1 auVar67 [16];
  undefined1 auVar66 [16];
  undefined1 auVar65 [16];
  undefined1 auVar68 [16];
  undefined **local_198;
  undefined1 local_190 [16];
  undefined1 local_180 [16];
  undefined1 local_170 [16];
  byte local_160 [4];
  int local_15c;
  undefined4 local_158;
  uint local_154;
  int local_150;
  undefined8 local_148;
  uint local_134;
  longlong *local_130;
  int *local_128;
  int *local_120;
  int local_114;
  undefined4 local_110;
  uint local_10c;
  ulonglong local_108;
  undefined8 local_100;
  int *local_f8;
  int local_ec;
  undefined8 local_e8;
  ulonglong local_e0;
  byte *local_d8;
  ulonglong local_d0;
  int local_c4;
  ulonglong local_c0;
  ulonglong local_b8;
  int local_ac;
  undefined8 *local_a8;
  int *local_a0;
  uint local_94;
  ulonglong *local_90;
  longlong *local_88;
  longlong *local_80;
  char local_71;
  undefined **local_70;
  
  local_c4 = 0;
  local_114 = 0;
  puVar12 = *param_1;
  if ((*(int *)(param_1 + 6) != 0) || (puVar12[99] != '\0')) {
    FUN_1400504b0((longlong)puVar12,param_2);
    puVar34 = (undefined8 *)0x0;
    goto joined_r0x000140066889;
  }
  local_15c = 0;
  local_a0 = param_2;
  local_90 = param_4;
  local_70 = param_1;
  if (param_3 == (byte *)0x0) {
    piVar31 = (int *)0x0;
LAB_1400669da:
    param_3 = (byte *)0x0;
  }
  else {
    if (((param_3[5] & 2) != 0) && (*(longlong *)(param_3 + 0x50) == 0)) {
      piVar31 = *(int **)(param_3 + 0x20);
      param_3[0x20] = 0;
      param_3[0x21] = 0;
      param_3[0x22] = 0;
      param_3[0x23] = 0;
      param_3[0x24] = 0;
      param_3[0x25] = 0;
      param_3[0x26] = 0;
      param_3[0x27] = 0;
      FUN_140050200((longlong)puVar12,(undefined8 *)param_3,1);
      goto LAB_1400669da;
    }
    piVar31 = (int *)0x0;
  }
  if (*(longlong *)(local_a0 + 2) == 0) {
    plVar22 = (longlong *)(local_a0 + 4);
  }
  else {
    plVar22 = (longlong *)(*(longlong *)(*local_70 + 0x20) + 0x18);
    lVar26 = -0x100000000;
    do {
      lVar26 = lVar26 + 0x100000000;
      lVar38 = *plVar22;
      plVar22 = plVar22 + 4;
    } while (lVar38 != *(longlong *)(local_a0 + 2));
    plVar22 = (longlong *)(*(longlong *)(*local_70 + 0x20) + (lVar26 >> 0x1b));
  }
  local_128 = piVar31;
  local_d8 = param_3;
  plVar22 = (longlong *)FUN_140011020((longlong *)local_70,0,*(byte **)(local_a0 + 6),*plVar22);
  puVar13 = *(ulonglong **)(local_a0 + 10);
  if (puVar13 != (ulonglong *)0x0) {
    puVar14 = *local_70;
    if ((puVar14 == (undefined *)0x0) || (*(longlong *)(puVar14 + 0x300) == 0)) {
      piVar31 = (int *)((longlong)puVar13 + 0x2c);
      *piVar31 = *piVar31 + -1;
      if (*piVar31 != 0) goto LAB_140066a8a;
    }
    FUN_140054e50((longlong)puVar14,puVar13);
  }
LAB_140066a8a:
  ppuVar29 = local_70;
  *(longlong **)(local_a0 + 10) = plVar22;
  if (plVar22 == (longlong *)0x0) {
LAB_1400672dc:
    local_a8 = (undefined8 *)0x0;
LAB_1400672e7:
    param_4 = local_90;
LAB_1400672ee:
    FUN_1400504b0((longlong)puVar12,local_a0);
    piVar31 = local_128;
    puVar34 = local_a8;
    param_3 = local_d8;
    if (local_128 == (int *)0x0) goto joined_r0x000140066889;
  }
  else {
    *(int *)((longlong)plVar22 + 0x2c) = *(int *)((longlong)plVar22 + 0x2c) + 1;
    if ((*(byte *)(local_a0 + 0x12) & 2) != 0) {
      plVar23 = (longlong *)plVar22[2];
      if (plVar23 != (longlong *)0x0) {
LAB_140066abf:
        lVar26 = 0;
        do {
          bVar6 = *(byte *)(*plVar23 + lVar26);
          if (bVar6 == *(byte *)(*(longlong *)(local_a0 + 0x1a) + lVar26)) {
            if ((ulonglong)bVar6 == 0) {
              *(longlong **)(local_a0 + 0x1c) = plVar23;
              goto LAB_140066b36;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar6] !=
                   (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(local_a0 + 0x1a) + lVar26)])
          goto LAB_140066af5;
          lVar26 = lVar26 + 1;
        } while( true );
      }
LAB_140066afe:
      local_a8 = (undefined8 *)0x0;
      FUN_1400117e0((longlong *)local_70);
      *(undefined1 *)((longlong)ppuVar29 + 0x1d) = 1;
      goto LAB_1400672e7;
    }
LAB_140066b36:
    if (plVar22[0xc] == 0) {
      uVar39 = 0xffff8000;
    }
    else {
      plVar23 = (longlong *)(*(longlong *)(puVar12 + 0x20) + 0x18);
      uVar39 = 0xffffffff;
      do {
        uVar39 = uVar39 + 1;
        lVar26 = *plVar23;
        plVar23 = plVar23 + 4;
      } while (lVar26 != plVar22[0xc]);
    }
    puVar14 = *local_70;
    if (((*(code **)(puVar14 + 0x1f8) != (code *)0x0) && (puVar14[0xc5] == '\0')) &&
       (*(char *)((longlong)local_70 + 0x10c) == '\0')) {
      uVar40 = (**(code **)(puVar14 + 0x1f8))
                         (*(undefined8 *)(puVar14 + 0x200),0x12,*plVar22,0,
                          *(undefined8 *)
                           (*(longlong *)(puVar12 + 0x20) + (longlong)(int)uVar39 * 0x20),
                          local_70[0x2a]);
      ppuVar29 = local_70;
      param_4 = local_90;
      if (uVar40 == 1) {
        uVar20 = 0x17;
      }
      else {
        if ((uVar40 & 0xfffffffd) == 0) {
          if (uVar40 == 0) goto LAB_140066b8b;
LAB_1400673ab:
          local_a8 = (undefined8 *)0x0;
          goto LAB_1400672e7;
        }
        uVar20 = 1;
      }
      FUN_1400117e0((longlong *)local_70);
      *(undefined4 *)(ppuVar29 + 3) = uVar20;
      local_a8 = (undefined8 *)0x0;
      goto LAB_1400672ee;
    }
LAB_140066b8b:
    ppuVar29 = local_70;
    local_110 = (undefined4)plVar22[6];
    local_a8 = (undefined8 *)0x0;
    plVar23 = (longlong *)FUN_1400b0210((longlong *)local_70,plVar22,0x7e,(int *)0x0,&local_134);
    cVar7 = *(char *)((longlong)plVar22 + 0x3f);
    iVar18 = FUN_140088650((ulonglong *)ppuVar29,plVar22);
    param_4 = local_90;
    if (iVar18 != 0) goto LAB_1400672ee;
    local_130 = plVar23;
    local_71 = cVar7;
    uVar24 = FUN_1400b0950((longlong *)local_70,(longlong)plVar22,local_134);
    if ((int)uVar24 != 0) {
LAB_140066c09:
      local_a8 = (undefined8 *)0x0;
      goto LAB_1400672ee;
    }
    plVar23 = (longlong *)FUN_140073ba0((longlong *)local_70);
    if (plVar23 == (longlong *)0x0) goto LAB_1400673ab;
    if (*(char *)((longlong)local_70 + 0x1e) == '\0') {
      *(byte *)(plVar23 + 0x1a) = *(byte *)(plVar23 + 0x1a) | 0x10;
    }
    FUN_140080d00((longlong *)local_70,local_d8 != (byte *)0x0 || local_130 != (longlong *)0x0,
                  uVar39);
    if ((local_90 == (ulonglong *)0x0) &&
       (uVar24 = FUN_1400be2e0((ulonglong *)local_70,plVar22,(longlong)local_d8,param_5,uVar39),
       (int)uVar24 != 0)) {
      iVar18 = 0;
      puVar34 = (undefined8 *)0x0;
LAB_140066f57:
      if (((*(char *)((longlong)local_70 + 0x1e) == '\0') && (local_70[0x15] == (undefined *)0x0))
         && (local_70[0x13] != (undefined *)0x0)) {
        FUN_1400b8300((ulonglong *)local_70);
      }
      local_a8 = puVar34;
      if (iVar18 != 0) {
        FUN_1400534d0((longlong)plVar23,0x51,iVar18,1);
        FUN_140053ac0(plVar23,1);
        if (*(char *)(*plVar23 + 99) == '\0') {
          FUN_14000d980((longlong *)plVar23[0x14],(undefined8 *)"rows inserted",-1,'\x01',
                        (undefined *)0x0);
        }
      }
      goto LAB_1400672e7;
    }
    ppuVar29 = local_70;
    local_80 = plVar23;
    local_ec = FUN_1400bef80((longlong *)local_70,uVar39,(longlong)plVar22);
    iVar18 = *(int *)(ppuVar29 + 7);
    local_10c = iVar18 + 1;
    local_b8 = (ulonglong)(uint)(int)*(short *)((longlong)plVar22 + 0x36);
    iVar19 = *(short *)((longlong)plVar22 + 0x36) + iVar18;
    local_ac = iVar19 + 1;
    *(int *)(ppuVar29 + 7) = local_ac;
    if (*(char *)((longlong)plVar22 + 0x3f) == '\x01') {
      local_ac = iVar19 + 2;
      *(int *)(ppuVar29 + 7) = local_ac;
      uVar40 = iVar18 + 2;
    }
    else {
      uVar40 = local_10c;
    }
    local_e0 = (ulonglong)uVar40;
    local_f8 = local_a0 + 2;
    local_94 = (uint)CONCAT11((char)(*(ushort *)(plVar22 + 6) >> 8),
                              (*(ushort *)(plVar22 + 6) & 0x440) == 0);
    local_120 = (int *)CONCAT44(local_120._4_4_,local_134);
    local_88 = plVar22;
    if (local_90 == (ulonglong *)0x0) {
LAB_140066e02:
      local_c0 = 0xffffffff;
    }
    else {
      uVar40 = (uint)local_90[1];
      if ((longlong)(int)uVar40 < 1) goto LAB_140066e02;
      uVar41 = *local_90;
      if (uVar40 < 8) {
        uVar25 = 0;
LAB_1400670b8:
        uVar35 = 0;
        do {
          *(undefined4 *)(uVar41 + uVar25 * 0x10 + 8 + uVar35) = 0xffffffff;
          uVar35 = uVar35 + 0x10;
        } while ((uVar40 & 7) << 4 != uVar35);
      }
      else {
        puVar37 = (undefined4 *)(uVar41 + 0x78);
        uVar25 = 0;
        do {
          puVar37[-0x1c] = 0xffffffff;
          puVar37[-0x18] = 0xffffffff;
          puVar37[-0x14] = 0xffffffff;
          puVar37[-0x10] = 0xffffffff;
          puVar37[-0xc] = 0xffffffff;
          puVar37[-8] = 0xffffffff;
          puVar37[-4] = 0xffffffff;
          *puVar37 = 0xffffffff;
          uVar25 = uVar25 + 8;
          puVar37 = puVar37 + 0x20;
        } while ((uVar40 & 0x7ffffff8) != uVar25);
        if ((uVar40 & 7) != 0) goto LAB_1400670b8;
      }
      local_d0 = *local_90;
      local_c0 = 0xffffffff;
      local_100 = CONCAT44(local_100._4_4_,local_110) & 0xffffffff00000080;
      uVar41 = 0;
      local_108 = (longlong)(int)uVar40;
      local_e8 = local_b8;
      do {
        lVar26 = *(longlong *)(local_d0 + uVar41 * 0x10);
        if (0 < (short)local_b8) {
          uVar25 = 0;
LAB_1400671b0:
          local_a8 = (undefined8 *)(local_88[1] + uVar25 * 0x18);
          lVar38 = 0;
          do {
            bVar6 = *(byte *)(lVar26 + lVar38);
            bVar8 = *(byte *)(*(longlong *)(local_88[1] + uVar25 * 0x18) + lVar38);
            if (bVar6 == bVar8) {
              if ((ulonglong)bVar6 == 0) {
                *(int *)(uVar41 * 0x10 + local_d0 + 8) = (int)uVar25;
                if ((*(byte *)((longlong)local_a8 + 0x12) & 0x60) != 0) {
                  FUN_1400117e0((longlong *)ppuVar29);
                  goto LAB_1400672dc;
                }
                if (uVar25 == (longlong)*(short *)((longlong)local_88 + 0x34)) {
                  local_c0 = uVar41;
                }
                local_94 = local_94 & 0xff;
                if (uVar41 != (uVar25 & 0xffffffff)) {
                  local_94 = 0;
                }
                goto LAB_14006716f;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[bVar8]) goto LAB_1400671f8;
            lVar38 = lVar38 + 1;
          } while( true );
        }
LAB_140067208:
        uVar24 = FUN_14001b360(lVar26);
        ppuVar29 = local_70;
        if (((int)uVar24 == 0) || ((int)local_100 != 0)) {
          FUN_1400117e0((longlong *)local_70);
          *(undefined1 *)((longlong)ppuVar29 + 0x1d) = 1;
          goto LAB_1400673ab;
        }
        local_94 = 0;
        local_c0 = uVar41;
LAB_14006716f:
        local_c0 = local_c0 & 0xffffffff;
        uVar41 = uVar41 + 1;
      } while (uVar41 != local_108);
    }
    plVar22 = local_88;
    pbVar36 = local_d8;
    piVar31 = local_128;
    uVar40 = (int)local_e0 + 1;
    if (local_d8 != (byte *)0x0) {
      iVar18 = local_ac + 1;
      *(int *)(ppuVar29 + 7) = iVar18;
      local_b8 = (ulonglong)*(uint *)(local_80 + 0x13);
      uVar41 = 0;
      FUN_140053550((longlong)local_80,0xd,iVar18,0,*(uint *)(local_80 + 0x13) + 1);
      local_160[0] = 0xd;
      local_158 = 0;
      local_a8 = (undefined8 *)0x0;
      local_154 = uVar40;
      if ((char)local_94 == '\0') {
        local_154 = 0;
      }
      local_148 = 0;
      local_150 = (int)*(short *)((longlong)plVar22 + 0x36);
      local_15c = iVar18;
      uVar25 = FUN_14005fa20(local_70,pbVar36,local_160,uVar41);
      plVar22 = local_80;
      uVar41 = local_b8;
      if ((int)uVar25 != 0) goto LAB_1400672e7;
      local_d0 = CONCAT44(local_d0._4_4_,uVar40);
      if ((puVar12[99] != '\0') || (*(int *)(local_70 + 6) != 0)) goto LAB_1400672dc;
      local_108 = (ulonglong)local_154;
      FUN_140081fe0((longlong)local_80,iVar18);
      if (*(char *)(*plVar22 + 99) == '\0') {
        iVar18 = (int)plVar22[0x13] + -1;
        if (-1 < (int)uVar41) {
          iVar18 = (int)uVar41;
        }
        puVar27 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar22[0x12]);
      }
      else {
        puVar27 = &DAT_14011eb68;
      }
      *(int *)(puVar27 + 8) = (int)plVar22[0x13];
      iVar18 = **(int **)(local_d8 + 0x20);
      if ((local_130 == (longlong *)0x0) &&
         (uVar24 = FUN_1400bf080((longlong *)local_70,uVar39,(longlong)local_88), (int)uVar24 == 0))
      {
        local_b8 = 0;
        local_94 = (uint)CONCAT71((int7)((ulonglong)uVar24 >> 8),1);
        plVar22 = local_88;
      }
      else {
        plVar22 = local_80;
        local_e8 = CONCAT44(local_e8._4_4_,iVar18);
        uVar39 = *(uint *)((longlong)local_70 + 0x34);
        local_b8 = (ulonglong)uVar39;
        *(uint *)((longlong)local_70 + 0x34) = uVar39 + 1;
        cVar7 = *(char *)((longlong)local_70 + 0x1f);
        if (cVar7 == '\0') {
          iVar19 = *(int *)(local_70 + 7) + 1;
          *(int *)(local_70 + 7) = iVar19;
LAB_140067a6a:
          iVar43 = *(int *)(local_70 + 7) + 1;
          *(int *)(local_70 + 7) = iVar43;
        }
        else {
          bVar6 = cVar7 - 1;
          *(byte *)((longlong)local_70 + 0x1f) = bVar6;
          iVar19 = *(int *)((longlong)local_70 + (ulonglong)bVar6 * 4 + 200);
          if (bVar6 == 0) goto LAB_140067a6a;
          *(byte *)((longlong)local_70 + 0x1f) = cVar7 - 2U;
          iVar43 = *(int *)((longlong)local_70 + (ulonglong)(byte)(cVar7 - 2U) * 4 + 200);
        }
        FUN_1400534d0((longlong)local_80,0x73,uVar39,iVar18);
        iVar21 = FUN_140073be0((longlong)plVar22,0xe,local_15c);
        FUN_140053550((longlong)plVar22,0x5f,(int)local_108,iVar18,iVar19);
        FUN_1400534d0((longlong)plVar22,0x7d,uVar39,iVar43);
        FUN_140053550((longlong)plVar22,0x7e,uVar39,iVar19,iVar43);
        FUN_140074180((longlong)plVar22,iVar21);
        if (*(char *)(*plVar22 + 99) == '\0') {
          iVar18 = (int)plVar22[0x13] + -1;
          if (-1 < iVar21) {
            iVar18 = iVar21;
          }
          puVar27 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar22[0x12]);
        }
        else {
          puVar27 = &DAT_14011eb68;
        }
        *(int *)(puVar27 + 8) = (int)plVar22[0x13];
        if (iVar19 != 0) {
          bVar6 = *(byte *)((longlong)local_70 + 0x1f);
          if ((ulonglong)bVar6 < 8) {
            *(byte *)((longlong)local_70 + 0x1f) = bVar6 + 1;
            *(int *)((longlong)local_70 + (ulonglong)bVar6 * 4 + 200) = iVar19;
          }
        }
        if (iVar43 != 0) {
          bVar6 = *(byte *)((longlong)local_70 + 0x1f);
          if ((ulonglong)bVar6 < 8) {
            *(byte *)((longlong)local_70 + 0x1f) = bVar6 + 1;
            *(int *)((longlong)local_70 + (ulonglong)bVar6 * 4 + 200) = iVar43;
          }
        }
        local_94 = 0;
        plVar22 = local_88;
        iVar18 = (int)local_e8;
      }
LAB_140067267:
      param_4 = local_90;
      uVar39 = (uint)local_c0;
      if ((local_90 == (ulonglong *)0x0) && (0 < iVar18)) {
        uVar9 = *(ushort *)((longlong)plVar22 + 0x34);
        uVar39 = (uint)(short)uVar9;
        uVar41 = (ulonglong)uVar39;
        puVar32 = (uint *)(plVar22 + 6);
        if ((-1 < (int)uVar39) && (!(uVar9 == 0 || (*puVar32 & 0x60) == 0))) {
          plVar23 = plVar22 + 1;
          if (uVar9 < 8) {
            uVar25 = uVar41;
          }
          else {
            local_e8 = CONCAT44(local_e8._4_4_,iVar18);
            uVar25 = (ulonglong)(uVar39 & 7);
            iVar19 = 0;
            iVar43 = 0;
            iVar21 = 0;
            lVar26 = *plVar23 + uVar41 * 0x18;
            lVar38 = 0;
            auVar47._8_4_ = 0xffffffff;
            auVar47._0_8_ = 0xffffffffffffffff;
            auVar47._12_4_ = 0xffffffff;
            iVar44 = 0;
            iVar46 = 0;
            iVar48 = 0;
            iVar49 = 0;
            uVar40 = uVar39;
            do {
              uVar10 = *(undefined2 *)(lVar26 + -6 + lVar38);
              uVar1 = *(undefined2 *)(lVar26 + -0x1e + lVar38);
              uVar2 = *(undefined2 *)(lVar26 + -0x36 + lVar38);
              uVar9 = *(ushort *)(lVar26 + -0x4e + lVar38);
              uVar11 = *(undefined2 *)(lVar26 + -0x66 + lVar38);
              uVar3 = *(undefined2 *)(lVar26 + -0x7e + lVar38);
              uVar4 = *(undefined2 *)(lVar26 + -0x96 + lVar38);
              uVar5 = *(ushort *)(lVar26 + -0xae + lVar38);
              auVar52._0_12_ = ZEXT212(uVar9) << 0x30;
              auVar52._12_2_ = uVar9;
              auVar52._14_2_ = uVar9;
              auVar51._12_4_ = auVar52._12_4_;
              auVar51._0_10_ = (unkuint10)uVar9 << 0x30;
              auVar51._10_2_ = uVar2;
              auVar53._8_8_ = (undefined8)(CONCAT64(auVar51._10_6_,CONCAT22(uVar2,uVar9)) >> 0x10);
              auVar53._6_2_ = uVar1;
              auVar53._4_2_ = uVar1;
              auVar53._2_2_ = uVar10;
              auVar53._0_2_ = uVar10;
              auVar53 = auVar53 & (undefined1  [16])u_________bbbb_1400fb670._0_16_;
              auVar54._0_2_ = -(ushort)(auVar53._0_2_ == 0);
              auVar54._2_2_ = -(ushort)(auVar53._2_2_ == 0);
              auVar54._4_2_ = -(ushort)(auVar53._4_2_ == 0);
              auVar54._6_2_ = -(ushort)(auVar53._6_2_ == 0);
              auVar54._8_2_ = -(ushort)(auVar53._8_2_ == 0);
              auVar54._10_2_ = -(ushort)(auVar53._10_2_ == 0);
              auVar54._12_2_ = -(ushort)(auVar53._12_2_ == 0);
              auVar54._14_2_ = -(ushort)(auVar53._14_2_ == 0);
              auVar54 = auVar54 ^ auVar47;
              uVar40 = uVar40 + auVar54._0_4_;
              iVar19 = iVar19 + auVar54._4_4_;
              iVar43 = iVar43 + auVar54._8_4_;
              iVar21 = iVar21 + auVar54._12_4_;
              auVar56._0_12_ = ZEXT212(uVar5) << 0x30;
              auVar56._12_2_ = uVar5;
              auVar56._14_2_ = uVar5;
              auVar55._12_4_ = auVar56._12_4_;
              auVar55._0_10_ = (unkuint10)uVar5 << 0x30;
              auVar55._10_2_ = uVar4;
              auVar57._8_8_ = (undefined8)(CONCAT64(auVar55._10_6_,CONCAT22(uVar4,uVar5)) >> 0x10);
              auVar57._6_2_ = uVar3;
              auVar57._4_2_ = uVar3;
              auVar57._2_2_ = uVar11;
              auVar57._0_2_ = uVar11;
              auVar57 = auVar57 & (undefined1  [16])u_________bbbb_1400fb670._0_16_;
              auVar58._0_2_ = -(ushort)(auVar57._0_2_ == 0);
              auVar58._2_2_ = -(ushort)(auVar57._2_2_ == 0);
              auVar58._4_2_ = -(ushort)(auVar57._4_2_ == 0);
              auVar58._6_2_ = -(ushort)(auVar57._6_2_ == 0);
              auVar58._8_2_ = -(ushort)(auVar57._8_2_ == 0);
              auVar58._10_2_ = -(ushort)(auVar57._10_2_ == 0);
              auVar58._12_2_ = -(ushort)(auVar57._12_2_ == 0);
              auVar58._14_2_ = -(ushort)(auVar57._14_2_ == 0);
              auVar58 = auVar58 ^ auVar47;
              iVar44 = iVar44 + auVar58._0_4_;
              iVar46 = iVar46 + auVar58._4_4_;
              iVar48 = iVar48 + auVar58._8_4_;
              iVar49 = iVar49 + auVar58._12_4_;
              lVar38 = lVar38 + -0xc0;
            } while ((ulonglong)(uVar39 * 8 & 0x3ffc0) * 3 + lVar38 != 0);
            uVar40 = iVar49 + iVar21 + iVar46 + iVar19 + iVar48 + iVar43 + iVar44 + uVar40;
            uVar41 = (ulonglong)uVar40;
            bVar42 = (uVar39 & 0x7ff8) == uVar39;
            plVar22 = local_88;
            uVar39 = uVar40;
            if (bVar42) goto LAB_140067511;
          }
          uVar35 = uVar25 + 1;
          pbVar36 = (byte *)(*plVar23 + uVar25 * 0x18 + -6);
          do {
            uVar39 = (int)uVar41 + -1 + (uint)((*pbVar36 & 0x60) == 0);
            uVar41 = (ulonglong)uVar39;
            uVar35 = uVar35 - 1;
            pbVar36 = pbVar36 + -0x18;
          } while (1 < uVar35);
        }
LAB_140067511:
        uVar9 = *(ushort *)((longlong)plVar22 + 0x36);
        uVar40 = (uint)(short)uVar9;
        iVar19 = 0;
        if (0 < (short)uVar9 && (*puVar32 & 0x62) != 0) {
          lVar26 = plVar22[1];
          if (uVar9 < 8) {
            uVar41 = 0;
            iVar19 = 0;
          }
          else {
            uVar41 = (ulonglong)(uVar40 & 0x7ff8);
            lVar38 = 0;
            auVar45._8_4_ = 0xffffffff;
            auVar45._0_8_ = 0xffffffffffffffff;
            auVar45._12_4_ = 0xffffffff;
            iVar46 = 0;
            iVar48 = 0;
            iVar49 = 0;
            iVar50 = 0;
            iVar19 = 0;
            iVar43 = 0;
            iVar21 = 0;
            iVar44 = 0;
            do {
              auVar59._0_2_ = -(ushort)((*(ushort *)(lVar26 + 0x12 + lVar38) & L'b') == 0);
              auVar59._2_2_ = -(ushort)((*(ushort *)(lVar26 + 0x2a + lVar38) & L'b') == 0);
              auVar59._4_2_ = -(ushort)((*(ushort *)(lVar26 + 0x42 + lVar38) & L'b') == 0);
              auVar59._6_2_ = -(ushort)((*(ushort *)(lVar26 + 0x5a + lVar38) & L'b') == 0);
              auVar59._8_2_ = 0xffff;
              auVar59._10_2_ = 0xffff;
              auVar59._12_2_ = 0xffff;
              auVar59._14_2_ = 0xffff;
              auVar59 = auVar59 ^ auVar45;
              auVar62._0_12_ = auVar59._0_12_;
              auVar62._12_2_ = auVar59._6_2_;
              auVar62._14_2_ = auVar59._6_2_;
              auVar61._12_4_ = auVar62._12_4_;
              auVar61._0_10_ = auVar59._0_10_;
              auVar61._10_2_ = auVar59._4_2_;
              auVar60._10_6_ = auVar61._10_6_;
              auVar60._0_8_ = auVar59._0_8_;
              auVar60._8_2_ = auVar59._4_2_;
              auVar63._8_8_ = auVar60._8_8_;
              auVar63._6_2_ = auVar59._2_2_;
              auVar63._4_2_ = auVar59._2_2_;
              auVar63._0_2_ = auVar59._0_2_;
              auVar63._2_2_ = auVar63._0_2_;
              auVar63 = auVar63 & _DAT_1400fb690;
              iVar46 = iVar46 + auVar63._0_4_;
              iVar48 = iVar48 + auVar63._4_4_;
              iVar49 = iVar49 + auVar63._8_4_;
              iVar50 = iVar50 + auVar63._12_4_;
              auVar64._0_2_ = -(ushort)((*(ushort *)(lVar26 + 0x72 + lVar38) & L'b') == 0);
              auVar64._2_2_ = -(ushort)((*(ushort *)(lVar26 + 0x8a + lVar38) & L'b') == 0);
              auVar64._4_2_ = -(ushort)((*(ushort *)(lVar26 + 0xa2 + lVar38) & L'b') == 0);
              auVar64._6_2_ = -(ushort)((*(ushort *)(lVar26 + 0xba + lVar38) & L'b') == 0);
              auVar64._8_2_ = 0xffff;
              auVar64._10_2_ = 0xffff;
              auVar64._12_2_ = 0xffff;
              auVar64._14_2_ = 0xffff;
              auVar64 = auVar64 ^ auVar45;
              auVar67._0_12_ = auVar64._0_12_;
              auVar67._12_2_ = auVar64._6_2_;
              auVar67._14_2_ = auVar64._6_2_;
              auVar66._12_4_ = auVar67._12_4_;
              auVar66._0_10_ = auVar64._0_10_;
              auVar66._10_2_ = auVar64._4_2_;
              auVar65._10_6_ = auVar66._10_6_;
              auVar65._0_8_ = auVar64._0_8_;
              auVar65._8_2_ = auVar64._4_2_;
              auVar68._8_8_ = auVar65._8_8_;
              auVar68._6_2_ = auVar64._2_2_;
              auVar68._4_2_ = auVar64._2_2_;
              auVar68._0_2_ = auVar64._0_2_;
              auVar68._2_2_ = auVar68._0_2_;
              auVar68 = auVar68 & _DAT_1400fb690;
              iVar19 = iVar19 + auVar68._0_4_;
              iVar43 = iVar43 + auVar68._4_4_;
              iVar21 = iVar21 + auVar68._8_4_;
              iVar44 = iVar44 + auVar68._12_4_;
              lVar38 = lVar38 + 0xc0;
            } while ((ulonglong)(uVar40 * 8 & 0x3ffc0) * 3 != lVar38);
            iVar19 = iVar44 + iVar50 + iVar43 + iVar48 + iVar21 + iVar49 + iVar19 + iVar46;
            if ((uVar40 & 0x7ff8) == uVar40) goto LAB_140067672;
          }
          pbVar36 = (byte *)(lVar26 + uVar41 * 0x18 + 0x12);
          lVar26 = uVar40 - uVar41;
          do {
            iVar19 = (iVar19 + 1) - (uint)((*pbVar36 & 0x62) == 0);
            pbVar36 = pbVar36 + 0x18;
            lVar26 = lVar26 + -1;
          } while (lVar26 != 0);
        }
LAB_140067672:
        if (iVar18 != uVar40 - iVar19) {
          FUN_1400117e0((longlong *)local_70);
          goto LAB_14006779f;
        }
      }
      else if ((local_90 != (ulonglong *)0x0) && (iVar18 != (int)local_90[1])) {
        FUN_1400117e0((longlong *)local_70);
LAB_14006779f:
        local_a8 = (undefined8 *)0x0;
        goto LAB_1400672ee;
      }
      local_100 = 0;
      if (((((puVar12[0x34] & 1) != 0) && (*(char *)((longlong)local_70 + 0x1e) == '\0')) &&
          (local_70[0x15] == (undefined *)0x0)) && (*(char *)((longlong)local_70 + 0xc5) == '\0')) {
        uVar40 = *(int *)(local_70 + 7) + 1;
        local_100 = (ulonglong)uVar40;
        *(uint *)(local_70 + 7) = uVar40;
        FUN_1400534d0((longlong)local_80,0x46,0,uVar40);
      }
      if (local_71 == '\x02') {
        local_a8 = (undefined8 *)0x0;
        uVar20 = (uint)local_d0;
      }
      else {
        uVar41 = FUN_1400b0c70((ulonglong *)local_70,plVar22,0x65,0,-1,(char *)0x0,&local_c4,
                               &local_114);
        uVar40 = (uint)uVar41;
        local_a8 = FUN_14001cfd0((longlong)puVar12,(longlong)(int)uVar40 * 4 + 8);
        if (local_a8 == (undefined8 *)0x0) goto LAB_140066c09;
        iVar19 = *(int *)(local_70 + 7);
        if ((int)uVar40 < 1) {
          uVar25 = 0;
        }
        else {
          plVar22 = local_88 + 2;
          uVar25 = uVar41 & 0xffffffff;
          if (uVar40 == 1) {
            uVar35 = 0;
          }
          else {
            uVar35 = 0;
            do {
              lVar26 = *plVar22;
              *(int *)(local_70 + 7) = iVar19 + 1;
              *(int *)((longlong)local_a8 + uVar35 * 4) = iVar19 + 1;
              uVar30 = (uint)*(ushort *)(lVar26 + 0x60);
              iVar19 = *(int *)(local_70 + 7);
              *(uint *)(local_70 + 7) = iVar19 + uVar30;
              lVar26 = *(longlong *)(lVar26 + 0x28);
              iVar19 = iVar19 + 1 + uVar30;
              *(int *)(local_70 + 7) = iVar19;
              *(int *)((longlong)local_a8 + uVar35 * 4 + 4) = iVar19;
              iVar19 = (uint)*(ushort *)(lVar26 + 0x60) + *(int *)(local_70 + 7);
              *(int *)(local_70 + 7) = iVar19;
              plVar22 = (longlong *)(lVar26 + 0x28);
              uVar35 = uVar35 + 2;
            } while ((uVar40 & 0x7ffffffe) != uVar35);
            if ((uVar41 & 1) == 0) goto LAB_14006782f;
          }
          lVar26 = *plVar22;
          *(int *)(local_70 + 7) = iVar19 + 1;
          *(int *)((longlong)local_a8 + uVar35 * 4) = iVar19 + 1;
          iVar19 = (uint)*(ushort *)(lVar26 + 0x60) + *(int *)(local_70 + 7);
          *(int *)(local_70 + 7) = iVar19;
        }
LAB_14006782f:
        *(int *)(local_70 + 7) = iVar19 + 1;
        *(int *)((longlong)local_a8 + uVar25 * 4) = iVar19 + 1;
        uVar20 = (uint)local_d0;
      }
      local_e8 = CONCAT44(local_e8._4_4_,iVar18);
      if (param_6 != (longlong *)0x0) {
        if (*(char *)((longlong)local_88 + 0x3f) == '\x02') {
          FUN_1400117e0((longlong *)local_70);
        }
        else if (*(char *)((longlong)local_88 + 0x3f) == '\x01') {
          FUN_1400117e0((longlong *)local_70);
        }
        else {
          uVar24 = FUN_14008a740((longlong *)local_70,(int *)*param_6);
          iVar19 = local_c4;
          iVar18 = local_114;
          if ((int)uVar24 == 0) {
            local_a0[0x13] = local_c4;
            piVar31 = local_a0;
            plVar22 = param_6;
            do {
              plVar22[8] = (longlong)piVar31;
              *(undefined4 *)(plVar22 + 9) = uVar20;
              *(int *)((longlong)plVar22 + 0x4c) = iVar19;
              *(int *)(plVar22 + 10) = iVar18;
              if (*plVar22 != 0) {
                uVar41 = FUN_1400bf1a0((longlong *)local_70,(longlong)local_a0,plVar22);
                piVar31 = local_a0;
                if ((int)uVar41 != 0) goto LAB_1400672e7;
              }
              plVar22 = (longlong *)plVar22[4];
            } while (plVar22 != (longlong *)0x0);
            goto LAB_140067910;
          }
        }
        goto LAB_1400672e7;
      }
LAB_140067910:
      plVar23 = local_80;
      local_d0 = CONCAT44(local_d0._4_4_,uVar20);
      if ((char)local_94 == '\0') {
        uVar20 = FUN_140073be0((longlong)local_80,0x26,(int)local_b8);
        local_f8 = (int *)CONCAT44(local_f8._4_4_,uVar20);
        local_ac = (int)plVar23[0x13];
      }
      else {
        if (local_d8 == (byte *)0x0) {
          local_ac = 0;
          local_f8 = (int *)((ulonglong)local_f8 & 0xffffffff00000000);
        }
        else {
          local_ac = FUN_140073be0((longlong)local_80,0xe,local_15c);
          plVar23 = local_80;
          if (-1 < (int)uVar39) {
            FUN_1400534d0((longlong)local_80,0x4e,uVar39 + (int)local_108,(int)local_e0);
            local_f8 = (int *)CONCAT44(local_f8._4_4_,local_ac);
            goto LAB_140067bd8;
          }
          local_f8 = (int *)CONCAT44(local_f8._4_4_,local_ac);
        }
        plVar23 = local_80;
      }
LAB_140067bd8:
      puVar13 = local_90;
      piVar31 = local_120;
      sVar17 = *(short *)((longlong)local_88 + 0x36);
      ppuVar29 = local_70;
      if (0 < sVar17) {
        uVar41 = (ulonglong)local_120 & 1;
        local_120 = local_128 + 2;
        uVar25 = 0;
        local_c0 = local_c0 & 0xffffffff00000000;
        pbVar36 = local_d8;
        uVar40 = (uint)local_d0;
        do {
          ppuVar16 = local_70;
          if (uVar25 == (longlong)*(short *)((longlong)local_88 + 0x34)) {
LAB_140067c32:
            FUN_140073be0((longlong)local_80,0x4a,uVar40);
LAB_140067c46:
            ppuVar29 = local_70;
          }
          else {
            lVar26 = local_88[1] + uVar25 * 0x18;
            uVar9 = *(ushort *)(local_88[1] + 0x12 + uVar25 * 0x18);
            if ((uVar9 & 0x62) == 0) {
              if (puVar13 == (ulonglong *)0x0) {
                if ((int)local_e8 == 0) {
                  uVar9 = *(ushort *)(lVar26 + 0x10);
                  if (((uVar9 != 0) && (*(char *)((longlong)local_88 + 0x3f) == '\0')) &&
                     ((piVar28 = (int *)local_88[10], piVar28 != (int *)0x0 &&
                      ((int)(uint)uVar9 <= *piVar28)))) goto LAB_140067e73;
LAB_140067e19:
                  pbVar36 = (byte *)0x0;
LAB_140067e1b:
                  FUN_140080140((longlong *)local_70,pbVar36,uVar40);
                  ppuVar29 = ppuVar16;
                  pbVar36 = local_d8;
                  goto LAB_140067c4d;
                }
                uVar35 = (ulonglong)((int)uVar25 - (uint)local_c0);
LAB_140067d71:
                iVar18 = (int)uVar35;
                if ((char)local_94 == '\0') {
                  FUN_140053550((longlong)local_80,0x5c,(int)local_b8,iVar18,uVar40);
                }
                else if (pbVar36 == (byte *)0x0) {
                  FUN_1400740c0((longlong)local_70,*(longlong *)(local_120 + (longlong)iVar18 * 8),
                                uVar40);
                }
                else if ((int)local_108 != (uint)local_d0) {
                  FUN_1400534d0((longlong)local_80,0x4f,iVar18 + (int)local_108,uVar40);
                }
              }
              else {
LAB_140067cec:
                if (0 < (longlong)(int)puVar13[1]) {
                  puVar32 = (uint *)(*puVar13 + 8);
                  uVar35 = 0;
                  do {
                    if (uVar25 == *puVar32) goto LAB_140067d71;
                    uVar35 = uVar35 + 1;
                    puVar32 = puVar32 + 4;
                  } while ((longlong)(int)puVar13[1] != uVar35);
                }
                uVar9 = *(ushort *)(lVar26 + 0x10);
                if ((((uVar9 == 0) || (*(char *)((longlong)local_88 + 0x3f) != '\0')) ||
                    (piVar28 = (int *)local_88[10], piVar28 == (int *)0x0)) ||
                   (*piVar28 < (int)(uint)uVar9)) {
                  pbVar33 = (byte *)0x0;
                }
                else {
                  pbVar33 = *(byte **)(piVar28 + (ulonglong)uVar9 * 8 + -6);
                }
                FUN_140080140((longlong *)local_70,pbVar33,uVar40);
              }
              goto LAB_140067c46;
            }
            local_c0 = CONCAT44(local_c0._4_4_,(uint)local_c0 + 1);
            if ((uVar9 & 0x20) == 0) {
              if ((uVar9 & 0x40) == 0) {
                if (puVar13 == (ulonglong *)0x0) {
                  uVar9 = *(ushort *)(lVar26 + 0x10);
                  if (((uVar9 == 0) || (*(char *)((longlong)local_88 + 0x3f) != '\0')) ||
                     ((piVar28 = (int *)local_88[10], piVar28 == (int *)0x0 ||
                      (*piVar28 < (int)(uint)uVar9)))) goto LAB_140067e19;
LAB_140067e73:
                  pbVar36 = *(byte **)(piVar28 + (ulonglong)uVar9 * 8 + -6);
                  goto LAB_140067e1b;
                }
                goto LAB_140067cec;
              }
              if (uVar41 != 0) goto LAB_140067c32;
            }
            else {
              uVar40 = uVar40 - 1;
            }
          }
LAB_140067c4d:
          uVar25 = uVar25 + 1;
          uVar40 = uVar40 + 1;
          sVar17 = *(short *)((longlong)local_88 + 0x36);
        } while ((longlong)uVar25 < (longlong)sVar17);
        plVar23 = local_80;
      }
      uVar40 = *(int *)((longlong)ppuVar29 + 0x44) - 1;
      *(uint *)((longlong)ppuVar29 + 0x44) = uVar40;
      if (((ulonglong)piVar31 & 1) != 0) {
        iVar18 = FUN_140078720((longlong)ppuVar29,sVar17 + 1);
        if ((int)uVar39 < 0) {
          FUN_1400534d0((longlong)plVar23,0x46,0xffffffff,iVar18);
        }
        else {
          if ((char)local_94 == '\0') {
            FUN_140053550((longlong)local_80,0x5c,(int)local_b8,uVar39,iVar18);
          }
          else {
            FUN_1400740c0((longlong)local_70,*(longlong *)(local_128 + (ulonglong)uVar39 * 8 + 2),
                          iVar18);
          }
          plVar22 = local_80;
          iVar19 = FUN_140073be0((longlong)local_80,0x33,iVar18);
          FUN_1400534d0((longlong)plVar22,0x46,0xffffffff,iVar18);
          plVar23 = local_80;
          if (*(char *)(*plVar22 + 99) == '\0') {
            iVar43 = (int)plVar22[0x13] + -1;
            if (-1 < iVar19) {
              iVar43 = iVar19;
            }
            puVar27 = (undefined1 *)((longlong)iVar43 * 0x18 + local_80[0x12]);
          }
          else {
            puVar27 = &DAT_14011eb68;
          }
          *(int *)(puVar27 + 8) = (int)plVar22[0x13];
          FUN_140073be0((longlong)local_80,0xf,iVar18);
        }
        plVar22 = local_88;
        iVar19 = iVar18 + 1;
        FUN_140053550((longlong)plVar23,0x4e,(uint)local_d0,iVar19,(short)local_88[7] + -1);
        if ((*(byte *)(plVar22 + 6) & 0x60) != 0) {
          FUN_1400b9bf0((longlong *)local_70,iVar19,(longlong)local_88);
        }
        if (local_71 != '\x02') {
          FUN_140082060(local_80,(longlong)local_88,iVar19);
        }
        plVar22 = local_88;
        FUN_1400b2250((longlong *)local_70,local_130,0x7e,(int *)0x0,1,(longlong)local_88,
                      ~(int)*(short *)((longlong)local_88 + 0x36) + iVar18,param_5,uVar40);
        iVar19 = (int)*(short *)((longlong)plVar22 + 0x36);
        plVar23 = local_80;
        if (iVar19 == 0) {
          if (iVar18 != 0) {
            bVar6 = *(byte *)((longlong)local_70 + 0x1f);
            if ((ulonglong)bVar6 < 8) {
              *(byte *)((longlong)local_70 + 0x1f) = bVar6 + 1;
              *(int *)((longlong)local_70 + (ulonglong)bVar6 * 4 + 200) = iVar18;
            }
          }
        }
        else if (*(int *)(local_70 + 5) <= iVar19) {
          *(int *)(local_70 + 5) = iVar19 + 1;
          *(int *)((longlong)local_70 + 0x2c) = iVar18;
        }
      }
      iVar18 = (int)local_100;
      if (local_71 != '\x02') {
        local_c0 = CONCAT44(local_c0._4_4_,uVar40);
        if (*(char *)((longlong)local_88 + 0x3f) == '\x01') {
          FUN_1400534d0((longlong)plVar23,0x49,0,local_10c);
        }
        iVar18 = (int)local_e0;
        if ((int)uVar39 < 0) {
          if (*(char *)((longlong)local_88 + 0x3f) == '\x01' || (char)local_110 < '\0') {
            iVar19 = 0;
            FUN_1400534d0((longlong)local_80,0x49,0,iVar18);
          }
          else {
LAB_14006824c:
            FUN_140053550((longlong)local_80,0x7d,local_c4,iVar18,local_ec);
            iVar19 = 1;
          }
        }
        else {
          if ((char)local_94 == '\0') {
            FUN_140053550((longlong)local_80,0x5c,(int)local_b8,uVar39,iVar18);
          }
          else if (local_d8 == (byte *)0x0) {
            if ((**(char **)(local_128 + (ulonglong)uVar39 * 8 + 2) == 'x') &&
               (*(char *)((longlong)local_88 + 0x3f) != '\x01')) goto LAB_14006824c;
            FUN_1400740c0((longlong)local_70,
                          (longlong)*(char **)(local_128 + (ulonglong)uVar39 * 8 + 2),iVar18);
          }
          plVar22 = local_80;
          uVar20 = (undefined4)local_e0;
          if (*(char *)((longlong)local_88 + 0x3f) == '\x01') {
            FUN_1400534d0((longlong)local_80,0x32,uVar20,(int)local_80[0x13] + 2);
          }
          else {
            iVar18 = FUN_140073be0((longlong)local_80,0x33,uVar20);
            FUN_140053550((longlong)plVar22,0x7d,local_c4,uVar20,local_ec);
            if (*(char *)(*plVar22 + 99) == '\0') {
              iVar19 = (int)plVar22[0x13] + -1;
              if (-1 < iVar18) {
                iVar19 = iVar18;
              }
              puVar27 = (undefined1 *)((longlong)iVar19 * 0x18 + local_80[0x12]);
            }
            else {
              puVar27 = &DAT_14011eb68;
            }
            *(int *)(puVar27 + 8) = (int)plVar22[0x13];
          }
          iVar18 = (int)local_e0;
          FUN_140073be0((longlong)local_80,0xf,iVar18);
          iVar19 = 0;
        }
        FUN_1400bf480((longlong)local_70,local_ec,iVar18);
        plVar22 = local_88;
        if ((*(byte *)(local_88 + 6) & 0x60) != 0) {
          FUN_1400b9bf0((longlong *)local_70,(uint)local_d0,(longlong)local_88);
        }
        ppuVar29 = local_70;
        plVar15 = local_88;
        iVar43 = local_c4;
        uVar40 = local_10c;
        iVar18 = local_114;
        if (*(char *)((longlong)plVar22 + 0x3f) == '\x01') {
          for (plVar22 = (longlong *)plVar22[10]; plVar22 != (longlong *)0x0;
              plVar22 = (longlong *)plVar22[5]) {
            if ((undefined *)*plVar22 == puVar12) goto LAB_14006834c;
          }
          plVar22 = (longlong *)0x0;
LAB_14006834c:
          FUN_1400b1010((longlong *)local_70,(longlong)local_88);
          plVar23 = local_80;
          FUN_140073cc0(local_80,10,1,*(short *)((longlong)plVar15 + 0x36) + 2,local_10c,plVar22,
                        0xfffffff4);
          if (0 < (longlong)(int)plVar23[0x13]) {
            uVar39 = 2;
            if (param_5 != 0xb) {
              uVar39 = param_5;
            }
            *(short *)(plVar23[0x12] + -0x16 + (longlong)(int)plVar23[0x13] * 0x18) = (short)uVar39;
          }
          ppuVar29 = (undefined **)local_70[0x14];
          if ((undefined **)local_70[0x14] == (undefined **)0x0) {
            ppuVar29 = local_70;
          }
          *(undefined1 *)((longlong)ppuVar29 + 0x21) = 1;
        }
        else {
          local_198 = (undefined **)((ulonglong)local_198 & 0xffffffff00000000);
          FUN_1400ba320(local_70,plVar22,(longlong)local_a8,local_c4,local_114,local_10c,0,
                        -1 < (int)uVar39,(byte)param_5,(uint)local_c0,(undefined4 *)&local_198,0,
                        param_6);
          FUN_1400b24c0(ppuVar29,plVar22,0,uVar40,0,0);
          if ((int)local_198 == 0) {
            uVar39 = 1;
          }
          else {
            uVar39 = (uint)(local_80[0x24] == 0);
          }
          FUN_1400bd990((longlong)local_70,(longlong)local_88,iVar43,iVar18,uVar40,
                        (longlong)local_a8,0,iVar19,uVar39);
          plVar23 = local_80;
        }
        iVar18 = (int)local_100;
        uVar40 = (uint)local_c0;
      }
      if (iVar18 != 0) {
        FUN_1400534d0((longlong)plVar23,0x54,iVar18,1);
      }
      if (local_130 != (longlong *)0x0) {
        FUN_1400b2250((longlong *)local_70,local_130,0x7e,(int *)0x0,2,(longlong)local_88,
                      (int)local_e0 + ~(int)*(short *)((longlong)local_88 + 0x36),param_5,uVar40);
      }
      FUN_14007a1f0((longlong)plVar23,uVar40);
      if ((char)local_94 == '\0') {
        FUN_1400534d0((longlong)plVar23,5,(int)local_b8,local_ac);
        if (*(char *)(*plVar23 + 99) == '\0') {
          iVar18 = (int)plVar23[0x13] + -1;
          if (-1 < (int)local_f8) {
            iVar18 = (int)local_f8;
          }
          puVar27 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar23[0x12]);
        }
        else {
          puVar27 = &DAT_14011eb68;
        }
        *(int *)(puVar27 + 8) = (int)plVar23[0x13];
        FUN_140073be0((longlong)plVar23,0x78,(int)local_b8);
      }
      else {
        if (local_d8 == (byte *)0x0) {
          puVar34 = local_a8;
          goto LAB_140066f57;
        }
        FUN_140074180((longlong)plVar23,local_ac);
        if (*(char *)(*plVar23 + 99) == '\0') {
          iVar18 = (int)plVar23[0x13] + -1;
          if (-1 < (int)local_f8) {
            iVar18 = (int)local_f8;
          }
          puVar27 = (undefined1 *)((longlong)iVar18 * 0x18 + local_80[0x12]);
        }
        else {
          puVar27 = &DAT_14011eb68;
        }
        *(int *)(puVar27 + 8) = (int)plVar23[0x13];
        plVar23 = local_80;
      }
      iVar18 = (int)local_100;
      puVar34 = local_a8;
      goto LAB_140066f57;
    }
    local_d0 = CONCAT44(local_d0._4_4_,uVar40);
    local_170 = (undefined1  [16])0x0;
    local_180 = (undefined1  [16])0x0;
    local_190 = (undefined1  [16])0x0;
    local_108 = 0;
    iVar18 = 0;
    local_198 = ppuVar29;
    if (local_128 == (int *)0x0) {
LAB_14006724c:
      local_b8 = 0xffffffff;
      local_94 = 0xffffff01;
      goto LAB_140067267;
    }
    iVar18 = *local_128;
    uVar24 = FUN_140082d90(&local_198,local_128);
    if ((int)uVar24 == 0) goto LAB_14006724c;
    FUN_1400504b0((longlong)puVar12,local_a0);
    puVar34 = (undefined8 *)0x0;
    param_4 = local_90;
  }
  FUN_140055d40((longlong)puVar12,piVar31);
  param_3 = local_d8;
joined_r0x000140066889:
  if (param_6 != (longlong *)0x0) {
    FUN_140055b60((longlong)puVar12,param_6);
  }
  if (param_3 != (byte *)0x0) {
    FUN_140050200((longlong)puVar12,(undefined8 *)param_3,1);
  }
  FUN_1400509d0((longlong)puVar12,param_4);
  if (puVar34 == (undefined8 *)0x0) {
    return;
  }
  if (puVar12 != (undefined *)0x0) {
    if (*(longlong *)(puVar12 + 0x300) != 0) {
      FUN_14001cf80((longlong)puVar12,(ulonglong)puVar34);
      return;
    }
    if (puVar34 < *(undefined8 **)(puVar12 + 0x1f0)) {
      if (*(undefined8 **)(puVar12 + 0x1e0) <= puVar34) {
        *puVar34 = *(undefined8 *)(puVar12 + 0x1d8);
        *(undefined8 **)(puVar12 + 0x1d8) = puVar34;
        return;
      }
      if (*(undefined8 **)(puVar12 + 0x1e8) <= puVar34) {
        *puVar34 = *(undefined8 *)(puVar12 + 0x1c8);
        *(undefined8 **)(puVar12 + 0x1c8) = puVar34;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar18 = (*DAT_14011ca60)(puVar34);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar18;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar34);
                    /* WARNING: Read-only address (ram,0x0001400fb670) is written */
                    /* WARNING: Read-only address (ram,0x0001400fb690) is written */
  return;
LAB_140066af5:
  plVar23 = (longlong *)plVar23[5];
  if (plVar23 == (longlong *)0x0) goto LAB_140066afe;
  goto LAB_140066abf;
LAB_1400671f8:
  uVar25 = uVar25 + 1;
  if (uVar25 == local_e8) goto LAB_140067208;
  goto LAB_1400671b0;
}

