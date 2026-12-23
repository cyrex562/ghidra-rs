
void FUN_140062f30(undefined **param_1,uint *param_2,uint *param_3)

{
  int *piVar1;
  byte bVar2;
  char cVar3;
  ushort uVar4;
  undefined *puVar5;
  longlong lVar6;
  ulonglong *puVar7;
  undefined *puVar8;
  byte *pbVar9;
  bool bVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  uint *puVar14;
  longlong *plVar15;
  longlong *plVar16;
  undefined8 uVar17;
  ulonglong uVar18;
  undefined7 extraout_var;
  byte *pbVar19;
  undefined1 *puVar20;
  uint uVar21;
  undefined8 unaff_RBX;
  undefined7 uVar23;
  longlong *plVar22;
  uint uVar24;
  ulonglong uVar25;
  longlong lVar26;
  undefined **ppuVar27;
  uint *puVar28;
  uint uVar29;
  undefined4 uVar30;
  undefined1 (*pauVar31) [16];
  ushort uVar32;
  uint uVar33;
  ulonglong uVar34;
  undefined **local_118;
  uint *local_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  ulonglong uStack_f0;
  undefined8 local_e8;
  ulonglong local_e0;
  undefined **local_d8;
  undefined *local_d0;
  ulonglong local_c8;
  ulonglong local_c0;
  longlong *local_b8;
  ulonglong local_b0;
  ulonglong local_a8;
  int local_a0;
  uint local_9c;
  undefined **local_98;
  ulonglong local_90;
  ulonglong local_88;
  uint *local_80;
  longlong *local_78;
  int local_6c;
  ulonglong local_68;
  int local_60;
  uint local_5c;
  undefined4 local_58;
  uint local_54;
  longlong *local_50;
  char local_41;
  
  local_60 = 0;
  local_6c = 0;
  puVar5 = *param_1;
  if ((*(int *)(param_1 + 6) == 0) && (puVar5[99] == '\0')) {
    if (*(longlong *)(param_2 + 2) == 0) {
      puVar14 = param_2 + 4;
    }
    else {
      plVar15 = (longlong *)(*(longlong *)(puVar5 + 0x20) + 0x18);
      lVar26 = -0x100000000;
      do {
        lVar26 = lVar26 + 0x100000000;
        lVar6 = *plVar15;
        plVar15 = plVar15 + 4;
      } while (lVar6 != *(longlong *)(param_2 + 2));
      puVar14 = (uint *)(*(longlong *)(puVar5 + 0x20) + (lVar26 >> 0x1b));
    }
    local_80 = param_2;
    plVar15 = (longlong *)
              FUN_140011020((longlong *)param_1,0,*(byte **)(param_2 + 6),*(longlong *)puVar14);
    puVar7 = *(ulonglong **)(local_80 + 10);
    if (puVar7 != (ulonglong *)0x0) {
      puVar8 = *param_1;
      if ((puVar8 == (undefined *)0x0) || (*(longlong *)(puVar8 + 0x300) == 0)) {
        piVar1 = (int *)((longlong)puVar7 + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 != 0) goto LAB_1400630a8;
      }
      FUN_140054e50((longlong)puVar8,puVar7);
    }
LAB_1400630a8:
    *(longlong **)(local_80 + 10) = plVar15;
    param_2 = local_80;
    if (plVar15 != (longlong *)0x0) {
      *(int *)((longlong)plVar15 + 0x2c) = *(int *)((longlong)plVar15 + 0x2c) + 1;
      if ((local_80[0x12] & 2) != 0) {
        plVar16 = (longlong *)plVar15[2];
        if (plVar16 != (longlong *)0x0) {
LAB_1400630d8:
          lVar26 = 0;
          do {
            bVar2 = *(byte *)(*plVar16 + lVar26);
            if (bVar2 == *(byte *)(*(longlong *)(local_80 + 0x1a) + lVar26)) {
              if ((ulonglong)bVar2 == 0) {
                *(longlong **)(local_80 + 0x1c) = plVar16;
                unaff_RBX = 0;
                goto LAB_14006314e;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar2] !=
                     (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(local_80 + 0x1a) + lVar26)])
            goto LAB_140063104;
            lVar26 = lVar26 + 1;
          } while( true );
        }
LAB_14006310d:
        pauVar31 = (undefined1 (*) [16])0x0;
        FUN_1400117e0((longlong *)param_1);
        *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
        param_2 = local_80;
        goto LAB_140062f78;
      }
LAB_14006314e:
      plVar16 = (longlong *)FUN_1400b0210((longlong *)param_1,plVar15,0x7f,(int *)0x0,(uint *)0x0);
      cVar3 = *(char *)((longlong)plVar15 + 0x3f);
      uVar30 = (undefined4)CONCAT71((int7)((ulonglong)unaff_RBX >> 8),1);
      if (plVar16 == (longlong *)0x0) {
        if ((((*param_1)[0x31] & 0x40) != 0) && (cVar3 == '\0')) {
          pbVar9 = (byte *)*plVar15;
          lVar26 = plVar15[0xc];
          puVar14 = (uint *)(lVar26 + 0x50);
          if (*(longlong *)(lVar26 + 0x60) == 0) {
            puVar28 = (uint *)(lVar26 + 0x54);
          }
          else {
            bVar2 = *pbVar9;
            if (bVar2 == 0) {
              uVar12 = 0;
            }
            else {
              uVar12 = 0;
              pbVar19 = pbVar9;
              do {
                pbVar19 = pbVar19 + 1;
                uVar12 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar12) * -0x61c8864f;
                bVar2 = *pbVar19;
              } while (bVar2 != 0);
            }
            puVar14 = (uint *)(*(longlong *)(lVar26 + 0x60) +
                              ((ulonglong)uVar12 % (ulonglong)*puVar14) * 0x10);
            uVar30 = 1;
            puVar28 = puVar14;
          }
          uVar12 = *puVar28;
          puVar28 = (uint *)&DAT_14011eb38;
          if (uVar12 != 0) {
            puVar28 = puVar14 + 2;
LAB_140063234:
            puVar28 = *(uint **)puVar28;
            uVar12 = uVar12 - 1;
            lVar26 = 0;
            do {
              bVar2 = *(byte *)(*(longlong *)(puVar28 + 6) + lVar26);
              uVar23 = (undefined7)((ulonglong)lVar26 >> 8);
              if (bVar2 == pbVar9[lVar26]) {
                if ((ulonglong)bVar2 == 0) {
                  uVar30 = (undefined4)CONCAT71(uVar23,1);
                  local_78 = plVar16;
                  break;
                }
              }
              else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar9[lVar26]])
              goto LAB_140063276;
              lVar26 = lVar26 + 1;
            } while( true );
          }
          goto LAB_14006329e;
        }
        goto LAB_1400632ac;
      }
      goto LAB_1400632ae;
    }
  }
  pauVar31 = (undefined1 (*) [16])0x0;
  goto LAB_140062f78;
LAB_140063104:
  plVar16 = (longlong *)plVar16[5];
  if (plVar16 == (longlong *)0x0) goto LAB_14006310d;
  goto LAB_1400630d8;
LAB_140063276:
  if (uVar12 == 0) goto code_r0x00014006327d;
  goto LAB_140063234;
code_r0x00014006327d:
  uVar30 = (undefined4)CONCAT71(uVar23,1);
  puVar28 = (uint *)&DAT_14011eb38;
  local_78 = plVar16;
LAB_14006329e:
  if ((*(longlong *)(puVar28 + 4) == 0) && (plVar15[9] == 0)) {
LAB_1400632ac:
    uVar30 = 0;
  }
LAB_1400632ae:
  iVar11 = FUN_140088650((ulonglong *)param_1,plVar15);
  if ((iVar11 == 0) &&
     (uVar17 = FUN_1400b0950((longlong *)param_1,(longlong)plVar15,
                             (uint)(plVar16 != (longlong *)0x0)), (int)uVar17 == 0)) {
    local_58 = CONCAT31(local_58._1_3_,cVar3);
    local_50 = (longlong *)CONCAT44(local_50._4_4_,uVar30);
    if (plVar15[0xc] == 0) {
      uVar12 = 0xffff8000;
    }
    else {
      plVar22 = (longlong *)(*(longlong *)(puVar5 + 0x20) + 0x18);
      uVar12 = 0xffffffff;
      do {
        uVar12 = uVar12 + 1;
        lVar26 = *plVar22;
        plVar22 = plVar22 + 4;
      } while (lVar26 != plVar15[0xc]);
    }
    uVar21 = 0;
    local_78 = plVar16;
    uVar18 = FUN_140080800((longlong *)param_1);
    pauVar31 = (undefined1 (*) [16])0x0;
    param_2 = local_80;
    if ((int)uVar18 == 1) goto LAB_140062f78;
    local_98 = (undefined **)CONCAT44(local_98._4_4_,(int)uVar18);
    uVar33 = *(uint *)((longlong)param_1 + 0x34);
    uVar24 = uVar33 + 1;
    local_90 = (ulonglong)uVar24;
    *(uint *)((longlong)param_1 + 0x34) = uVar24;
    local_80[0x13] = uVar33;
    lVar26 = plVar15[2];
    if (lVar26 != 0) {
      uVar21 = 0;
      do {
        uVar21 = uVar21 + 1;
        lVar26 = *(longlong *)(lVar26 + 0x28);
      } while (lVar26 != 0);
      *(uint *)((longlong)param_1 + 0x34) = uVar24 + uVar21;
    }
    if ((char)local_58 == '\x02') {
      local_d0 = param_1[0x2a];
      param_1[0x2a] = (undefined *)*plVar15;
      local_d8 = param_1;
    }
    else {
      local_d8 = (undefined **)0x0;
      local_d0 = (undefined *)0x0;
    }
    plVar16 = (longlong *)FUN_140073ba0((longlong *)param_1);
    if (plVar16 == (longlong *)0x0) {
LAB_14006346a:
      pauVar31 = (undefined1 (*) [16])0x0;
    }
    else {
      bVar2 = (byte)local_50;
      uVar24 = (uint)(byte)local_50;
      if (*(char *)((longlong)param_1 + 0x1e) == '\0') {
        *(byte *)(plVar16 + 0x1a) = *(byte *)(plVar16 + 0x1a) | 0x10;
      }
      uVar29 = (uint)(byte)local_50;
      local_88 = (ulonglong)uVar33;
      local_50 = plVar16;
      FUN_140080d00((longlong *)param_1,bVar2,uVar12);
      if ((char)local_58 == '\x02') {
        local_c0 = CONCAT44(local_c0._4_4_,uVar29);
        iVar11 = (int)local_88;
        FUN_1400b0a30(param_1,plVar15,(char *)param_3,iVar11);
        uVar24 = (uint)local_c0;
        local_6c = iVar11;
        local_60 = iVar11;
      }
      local_f8 = 0;
      uStack_f0 = 0;
      local_108 = 0;
      uStack_100 = 0;
      local_e8 = 0;
      local_110 = local_80;
      local_118 = param_1;
      bVar10 = FUN_140082ca0(&local_118,(longlong)param_3);
      uVar18 = 0;
      if ((int)CONCAT71(extraout_var,bVar10) != 0) goto LAB_14006346a;
      local_68 = uVar18;
      if (((((puVar5[0x34] & 1) != 0) && (*(char *)((longlong)param_1 + 0x1e) == '\0')) &&
          (param_1[0x15] == (undefined *)0x0)) && (*(char *)((longlong)param_1 + 0xc5) == '\0')) {
        uVar33 = *(int *)(param_1 + 7) + 1;
        local_68 = (ulonglong)uVar33;
        *(uint *)(param_1 + 7) = uVar33;
        FUN_1400534d0((longlong)local_50,0x46,0,uVar33);
      }
      if (((uVar24 == 0) && (param_3 == (uint *)0x0)) &&
         (((int)local_98 == 0 && (*(char *)((longlong)plVar15 + 0x3f) != '\x01')))) {
        FUN_140074560((longlong *)param_1,uVar12,(int)plVar15[5],'\x01',*plVar15);
        if ((*(byte *)(plVar15 + 6) & 0x80) == 0) {
          FUN_140073cc0(local_50,0x8f,(int)plVar15[5],uVar12,
                        -(uint)((uint)local_68 == 0) | (uint)local_68,(longlong *)*plVar15,
                        0xffffffff);
        }
        lVar26 = plVar15[2];
        pauVar31 = (undefined1 (*) [16])0x0;
        uVar21 = (uint)local_68;
        if (lVar26 != 0) {
          local_78 = (longlong *)CONCAT44(local_78._4_4_,-(uint)(uVar21 == 0) | uVar21);
          do {
            FUN_1400534d0((longlong)local_50,0x8f,*(undefined4 *)(lVar26 + 0x58),uVar12);
            if (((*(uint *)(lVar26 + 100) & 3) == 2) && ((*(byte *)(plVar15 + 6) & 0x80) != 0)) {
              puVar20 = &DAT_14011eb68;
              if (*(char *)(*local_50 + 99) == '\0') {
                puVar20 = (undefined1 *)
                          (local_50[0x12] + (longlong)(int)local_50[0x13] * 0x18 + -0x18);
              }
              *(undefined4 *)(puVar20 + 0xc) = local_78._0_4_;
            }
            lVar26 = *(longlong *)(lVar26 + 0x28);
          } while (lVar26 != 0);
          goto LAB_140063e36;
        }
LAB_140063e3d:
        if (((*(char *)((longlong)param_1 + 0x1e) == '\0') && (param_1[0x15] == (undefined *)0x0))
           && (param_1[0x13] != (undefined *)0x0)) {
          FUN_1400b8300((ulonglong *)param_1);
          uVar21 = (uint)local_68;
        }
        if (uVar21 != 0) {
          FUN_1400534d0((longlong)local_50,0x51,uVar21,1);
          FUN_140053ac0(local_50,1);
          if (*(char *)(*local_50 + 99) == '\0') {
            FUN_14000d980((longlong *)local_50[0x14],(undefined8 *)"rows deleted",-1,'\x01',
                          (undefined *)0x0);
          }
        }
      }
      else {
        uVar32 = 0x14;
        if (uVar24 == 0) {
          uVar32 = (ushort)((uStack_f0 & 0x40) == 0) * 8 + 0x14;
        }
        if ((*(byte *)(plVar15 + 6) & 0x80) == 0) {
          uVar12 = *(int *)(param_1 + 7) + 1;
          local_b0 = (ulonglong)uVar12;
          *(uint *)(param_1 + 7) = uVar12;
          local_98 = (undefined **)0x0;
          uVar17 = FUN_1400534d0((longlong)local_50,0x49,0,uVar12);
          local_5c = (uint)CONCAT62((int6)((ulonglong)uVar17 >> 0x10),1);
          local_54 = 0;
          local_a8 = 0;
          local_a0 = 0;
        }
        else {
          lVar26 = plVar15[2];
          local_b0 = 0;
          for (; lVar26 != 0; lVar26 = *(longlong *)(lVar26 + 0x28)) {
            if ((*(uint *)(lVar26 + 100) & 3) == 2) goto LAB_1400635af;
          }
          lVar26 = 0;
LAB_1400635af:
          uVar4 = *(ushort *)(lVar26 + 0x5e);
          uVar12 = *(uint *)((longlong)param_1 + 0x34);
          local_a8 = (ulonglong)uVar12;
          local_54 = *(int *)(param_1 + 7) + 1;
          local_5c = (uint)uVar4;
          *(int *)(param_1 + 7) = *(int *)(param_1 + 7) + (int)(short)uVar4;
          *(uint *)((longlong)param_1 + 0x34) = uVar12 + 1;
          local_98 = param_1;
          local_a0 = FUN_1400534d0((longlong)local_50,0x73,uVar12,(int)(short)uVar4);
          ppuVar27 = local_98;
          local_98 = (undefined **)lVar26;
          FUN_140074590((ulonglong *)ppuVar27,lVar26);
        }
        pauVar31 = (undefined1 (*) [16])0x0;
        plVar16 = FUN_140091ff0(param_1,local_80,param_3,(int *)0x0,(int *)0x0,uVar32,(int)local_90)
        ;
        uVar18 = local_88;
        if (plVar16 != (longlong *)0x0) {
          uVar34 = plVar16[5];
          local_41 = *(char *)((longlong)plVar16 + 0x42);
          if (local_41 != '\x01') {
            ppuVar27 = (undefined **)param_1[0x14];
            if ((undefined **)param_1[0x14] == (undefined **)0x0) {
              ppuVar27 = param_1;
            }
            *(undefined1 *)(ppuVar27 + 4) = 1;
          }
          iVar11 = (int)local_88;
          local_b8 = plVar16;
          if ((*(byte *)((longlong)plVar16 + 0x44) & 1) != 0) {
            FUN_140073be0((longlong)local_50,0x8d,iVar11);
          }
          local_c8 = uVar34 >> 0x20;
          uVar25 = local_68;
          if ((int)local_68 != 0) {
            FUN_1400534d0((longlong)local_50,0x54,(int)local_68,1);
          }
          if (local_98 == (undefined **)0x0) {
            local_54 = *(int *)(param_1 + 7) + 1;
            *(uint *)(param_1 + 7) = local_54;
            ppuVar27 = (undefined **)0xffffffff;
            FUN_14007ac70(local_50,(longlong)plVar15,iVar11,0xffffffff,local_54);
            if (local_41 != '\0') goto LAB_140063872;
            uVar18 = (ulonglong)local_54;
            uVar17 = FUN_1400534d0((longlong)local_50,0x9a,(int)local_b0,local_54);
            local_5c = (uint)CONCAT62((int6)((ulonglong)uVar17 >> 0x10),1);
LAB_140063a39:
            FUN_140096800(local_b8);
            if ((char)local_58 != '\x02') {
              FUN_1400b0c70((ulonglong *)param_1,plVar15,0x65,
                            (ushort)CONCAT71((int7)(uVar18 >> 8),8),iVar11,(char *)0x0,&local_60,
                            &local_6c);
            }
            plVar16 = local_50;
            if (local_98 == (undefined **)0x0) {
              pauVar31 = (undefined1 (*) [16])0x0;
              uVar18 = FUN_140053550((longlong)local_50,0x2d,(int)local_b0,0,local_54);
              plVar22 = (longlong *)(uVar18 & 0xffffffff);
              local_58 = (undefined4)CONCAT71((int7)(uVar18 >> 8),1);
              local_90 = local_90 & 0xffffffff00000000;
            }
            else {
              uVar30 = (undefined4)local_a8;
              uVar12 = FUN_140073be0((longlong)local_50,0x26,uVar30);
              plVar22 = (longlong *)(ulonglong)uVar12;
              if (*(char *)((longlong)plVar15 + 0x3f) == '\x01') {
                uVar17 = FUN_140053550((longlong)plVar16,0x5c,uVar30,0,local_54);
              }
              else {
                uVar17 = FUN_1400534d0((longlong)plVar16,0x84,uVar30,local_54);
              }
              pauVar31 = (undefined1 (*) [16])0x0;
              local_58 = (undefined4)CONCAT71((int7)((ulonglong)uVar17 >> 8),1);
              local_90 = local_90 & 0xffffffff00000000;
            }
LAB_140063c0a:
            if (*(char *)((longlong)plVar15 + 0x3f) == '\x01') {
              local_78 = plVar22;
              goto LAB_140063c1f;
            }
            FUN_1400b10f0(param_1,plVar15,local_78,local_60,local_6c,local_54,(short)local_5c,
                          *(char *)((longlong)param_1 + 0x1e) == '\0',0xb,local_41,(int)local_c8);
            plVar15 = local_50;
          }
          else {
            local_9c = (uint)(short)local_5c;
            ppuVar27 = param_1;
            local_e0 = uVar34;
            if (0 < (short)local_5c) {
              local_90 = (ulonglong)local_9c;
              local_c0 = (ulonglong)local_54;
              uVar34 = 0;
              do {
                uVar12 = (uint)*(short *)(*(longlong *)((longlong)local_98 + 8) + uVar34 * 2);
                ppuVar27 = (undefined **)(ulonglong)uVar12;
                uVar25 = uVar18 & 0xffffffff;
                FUN_14007ac70(local_50,(longlong)plVar15,iVar11,uVar12,(int)local_c0 + (int)uVar34);
                uVar34 = uVar34 + 1;
              } while (local_90 != uVar34);
            }
            if (local_41 == '\0') {
              uVar33 = *(int *)(param_1 + 7) + 1;
              *(uint *)(param_1 + 7) = uVar33;
              plVar16 = (longlong *)
                        FUN_1400aaca0((longlong)*param_1,(longlong)local_98,uVar25,ppuVar27);
              uVar21 = local_54;
              uVar12 = local_9c;
              FUN_140073cc0(local_50,0x5f,local_54,local_9c,uVar33,plVar16,local_9c);
              uVar18 = (ulonglong)uVar33;
              FUN_140011af0(local_50,0x88,(int)local_a8,uVar33,uVar21,uVar12);
              local_5c = 0;
              iVar11 = (int)local_88;
              local_54 = uVar33;
              goto LAB_140063a39;
            }
            uVar34 = local_e0;
LAB_140063872:
            uVar18 = (ulonglong)(uVar21 + 2);
            pauVar31 = (undefined1 (*) [16])FUN_14001cfd0((longlong)puVar5,uVar18);
            if (pauVar31 == (undefined1 (*) [16])0x0) {
              FUN_140096800(local_b8);
              goto LAB_14006346a;
            }
            FUN_1400d1de0(pauVar31,(uint)CONCAT71((int7)(uVar18 >> 8),1),(ulonglong)uVar21 + 1);
            (*pauVar31)[(ulonglong)uVar21 + 1] = 0;
            if (-1 < (int)uVar34) {
              (*pauVar31)[(int)uVar34 - (int)local_88] = 0;
            }
            if (-1 < (longlong)uVar34) {
              (*pauVar31)[(int)local_c8 - (int)local_88] = 0;
            }
            if (local_a0 != 0) {
              FUN_14007f080(local_50,local_a0);
            }
            plVar16 = local_50;
            iVar11 = *(int *)((longlong)param_1 + 0x44) + -1;
            local_90 = CONCAT44(local_90._4_4_,iVar11);
            *(int *)((longlong)param_1 + 0x44) = iVar11;
            if ((char)local_58 != '\x02') {
              if (local_41 == '\x02') {
                iVar13 = FUN_140073c50((longlong)local_50,0x11);
                FUN_1400b0c70((ulonglong *)param_1,plVar15,0x65,
                              (ushort)CONCAT71((int7)((ulonglong)ppuVar27 >> 8),8),(int)local_88,
                              (char *)pauVar31,&local_60,&local_6c);
                iVar11 = (int)plVar16[0x13] + -1;
                if (iVar13 == iVar11) {
                  *(int *)(local_50 + 0x13) = iVar13;
                }
                else {
                  if (*(char *)(*local_50 + 99) == '\0') {
                    if (-1 < iVar13) {
                      iVar11 = iVar13;
                    }
                    puVar20 = (undefined1 *)((longlong)iVar11 * 0x18 + local_50[0x12]);
                  }
                  else {
                    puVar20 = &DAT_14011eb68;
                  }
                  *(int *)(puVar20 + 8) = (int)plVar16[0x13];
                }
              }
              else {
                FUN_1400b0c70((ulonglong *)param_1,plVar15,0x65,
                              (ushort)CONCAT71((int7)((ulonglong)ppuVar27 >> 8),8),(int)local_88,
                              (char *)pauVar31,&local_60,&local_6c);
              }
            }
            if (*(char *)((longlong)plVar15 + 0x3f) != '\x01') {
              if ((*pauVar31)[local_60 - (int)local_88] != '\0') {
                FUN_140011af0(local_50,0x1e,local_60,(uint)local_90,local_54,(int)(short)local_5c);
              }
              local_58 = 0;
              plVar22 = (longlong *)0x0;
              goto LAB_140063c0a;
            }
            local_78 = (longlong *)0x0;
            local_58 = 0;
LAB_140063c1f:
            for (plVar16 = (longlong *)plVar15[10]; plVar16 != (longlong *)0x0;
                plVar16 = (longlong *)plVar16[5]) {
              if ((undefined *)*plVar16 == puVar5) goto LAB_140063c3e;
            }
            plVar16 = (longlong *)0x0;
LAB_140063c3e:
            FUN_1400b1010((longlong *)param_1,(longlong)plVar15);
            ppuVar27 = (undefined **)param_1[0x14];
            if ((undefined **)param_1[0x14] == (undefined **)0x0) {
              ppuVar27 = param_1;
            }
            *(undefined1 *)((longlong)ppuVar27 + 0x21) = 1;
            if ((local_41 == '\x01') &&
               (FUN_140073be0((longlong)local_50,0x78,(int)local_88),
               param_1[0x14] == (undefined *)0x0)) {
              *(undefined1 *)(param_1 + 4) = 0;
            }
            plVar15 = local_50;
            FUN_140073cc0(local_50,10,0,1,local_54,plVar16,0xfffffff4);
            if (0 < (longlong)(int)plVar15[0x13]) {
              *(undefined2 *)(plVar15[0x12] + -0x16 + (longlong)(int)plVar15[0x13] * 0x18) = 2;
            }
            plVar22 = local_78;
          }
          if ((char)local_58 == '\0') {
            FUN_14007a1f0((longlong)plVar15,(uint)local_90);
            FUN_140096800(local_b8);
          }
          else {
            iVar11 = (int)plVar22;
            if (local_98 != (undefined **)0x0) {
              FUN_1400534d0((longlong)plVar15,5,(int)local_a8,iVar11 + 1);
              if (*(char *)(*local_50 + 99) == '\0') {
                iVar13 = (int)local_50[0x13] + -1;
                if (-1 < iVar11) {
                  iVar13 = iVar11;
                }
                puVar20 = (undefined1 *)((longlong)iVar13 * 0x18 + local_50[0x12]);
              }
              else {
                puVar20 = &DAT_14011eb68;
              }
              uVar21 = (uint)local_68;
              *(int *)(puVar20 + 8) = (int)local_50[0x13];
              goto LAB_140063e3d;
            }
            FUN_140074180((longlong)plVar15,iVar11);
            if (*(char *)(*plVar15 + 99) == '\0') {
              iVar13 = (int)plVar15[0x13] + -1;
              if (-1 < iVar11) {
                iVar13 = iVar11;
              }
              puVar20 = (undefined1 *)((longlong)iVar13 * 0x18 + local_50[0x12]);
            }
            else {
              puVar20 = &DAT_14011eb68;
            }
            *(int *)(puVar20 + 8) = (int)plVar15[0x13];
          }
LAB_140063e36:
          uVar21 = (uint)local_68;
          goto LAB_140063e3d;
        }
      }
    }
    if (local_d8 != (undefined **)0x0) {
      local_d8[0x2a] = local_d0;
    }
  }
  else {
    pauVar31 = (undefined1 (*) [16])0x0;
  }
  param_2 = local_80;
LAB_140062f78:
  FUN_1400504b0((longlong)puVar5,(int *)param_2);
  if (param_3 != (uint *)0x0) {
    FUN_14004fd70((longlong)puVar5,(char *)param_3);
  }
  if (pauVar31 == (undefined1 (*) [16])0x0) {
    return;
  }
  if (puVar5 != (undefined *)0x0) {
    if (*(longlong *)(puVar5 + 0x300) != 0) {
      FUN_14001cf80((longlong)puVar5,(ulonglong)pauVar31);
      return;
    }
    if (pauVar31 < *(undefined1 (**) [16])(puVar5 + 0x1f0)) {
      if (*(undefined1 (**) [16])(puVar5 + 0x1e0) <= pauVar31) {
        *(undefined8 *)*pauVar31 = *(undefined8 *)(puVar5 + 0x1d8);
        *(undefined1 (**) [16])(puVar5 + 0x1d8) = pauVar31;
        return;
      }
      if (*(undefined1 (**) [16])(puVar5 + 0x1e8) <= pauVar31) {
        *(undefined8 *)*pauVar31 = *(undefined8 *)(puVar5 + 0x1c8);
        *(undefined1 (**) [16])(puVar5 + 0x1c8) = pauVar31;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar11 = (*DAT_14011ca60)(pauVar31);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar31);
  return;
}

