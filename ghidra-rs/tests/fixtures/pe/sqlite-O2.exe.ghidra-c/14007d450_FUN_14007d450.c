
void FUN_14007d450(ulonglong *param_1,longlong param_2,uint *param_3,ulonglong *param_4,
                  longlong param_5,uint *param_6)

{
  short sVar1;
  ushort uVar2;
  uint uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined8 uVar6;
  longlong lVar7;
  int iVar8;
  int iVar9;
  longlong lVar10;
  longlong *plVar11;
  uint *puVar12;
  undefined8 *puVar13;
  byte *pbVar14;
  longlong lVar15;
  ulonglong uVar16;
  ulonglong *puVar17;
  int *piVar18;
  char cVar19;
  byte bVar20;
  undefined *puVar21;
  undefined1 *puVar22;
  longlong *plVar23;
  char *pcVar24;
  undefined1 uVar25;
  uint uVar26;
  byte *pbVar27;
  byte *pbVar28;
  undefined **ppuVar29;
  int *piVar30;
  uint uVar31;
  uint *puVar32;
  uint *puVar33;
  char *pcVar34;
  byte bVar35;
  ulonglong *puVar36;
  char *pcVar37;
  ulonglong uVar38;
  uint *puVar39;
  uint uVar40;
  bool bVar41;
  int iVar42;
  int iVar43;
  byte local_c0 [4];
  uint local_bc;
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 local_b0;
  undefined4 uStack_ac;
  byte *local_a8;
  short local_9c;
  undefined4 local_98;
  undefined8 local_90;
  uint *local_88;
  ulonglong local_80;
  undefined8 *local_78;
  longlong local_70;
  longlong *local_68;
  longlong *local_60;
  char local_51;
  ulonglong local_50;
  undefined **local_48;
  
  uVar3 = *(uint *)((longlong)param_1 + 0x34);
  puVar33 = (uint *)(ulonglong)uVar3;
  *(uint *)((longlong)param_1 + 0x34) = uVar3 + 1;
  local_68 = (longlong *)param_1[2];
  puVar12 = param_3;
  puVar36 = param_4;
  if (local_68 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    local_68 = FUN_1400119b0((longlong *)param_1);
  }
  if (param_4 == (ulonglong *)0x0) {
    param_4 = (ulonglong *)0x0;
  }
  else if ((*(byte *)(param_2 + 5) & 8) != 0) {
    puVar39 = *(uint **)(*(longlong *)(param_2 + 0x20) + 0x20);
    uVar40 = *puVar39;
    if ((longlong)(int)uVar40 < 1) {
      uVar16 = 0;
    }
    else {
      uVar16 = 0;
      do {
        puVar12 = puVar39 + uVar16 * 8 + 2;
        while( true ) {
          puVar12 = *(uint **)puVar12;
          bVar35 = (byte)*puVar12;
          if (1 < bVar35 - 0xac) break;
          puVar12 = puVar12 + 4;
        }
        if (bVar35 == 0xaf) {
          bVar35 = *(byte *)((longlong)puVar12 + 2);
        }
        puVar36 = (ulonglong *)(ulonglong)bVar35;
        if ((2 < bVar35 - 0x98) && (bVar35 != 0x74)) {
          if ((bVar35 != 0xa6) ||
             (((*(byte *)((longlong)puVar12 + 6) & 0x10) != 0 ||
              (puVar36 = *(ulonglong **)(puVar12 + 0x10), puVar36 == (ulonglong *)0x0))))
          goto LAB_14007d596;
          puVar32 = (uint *)(longlong)(short)puVar12[0xc];
          puVar12 = puVar32;
          if ((-1 < (longlong)puVar32) &&
             ((puVar36 = (ulonglong *)puVar36[1], puVar36 != (ulonglong *)0x0 &&
              (puVar12 = (uint *)((longlong)puVar32 * 3),
              (puVar36[(longlong)puVar32 * 3 + 1] & 0xf) == 0)))) goto LAB_14007d596;
        }
        uVar16 = uVar16 + 1;
      } while (uVar16 != (longlong)(int)uVar40);
      uVar16 = (ulonglong)uVar40;
    }
LAB_14007d596:
    if ((uint)uVar16 == uVar40) {
      param_4 = (ulonglong *)0x0;
    }
  }
  local_70 = param_2;
  local_48 = (undefined **)param_1;
  if (((((((int)param_1[6] == 0) && ((*(uint *)(param_2 + 4) & 0x820) == 0x800)) &&
        (lVar15 = *(longlong *)(param_2 + 0x20), *(longlong *)(lVar15 + 0x50) == 0)) &&
       (((*(byte *)(lVar15 + 4) & 9) == 0 && (*(longlong *)(lVar15 + 0x60) == 0)))) &&
      (*(longlong *)(lVar15 + 0x30) == 0)) &&
     (((piVar18 = *(int **)(lVar15 + 0x28), *piVar18 == 1 && (*(longlong *)(piVar18 + 0xc) == 0)) &&
      (local_78 = *(undefined8 **)(piVar18 + 10), *(char *)((longlong)local_78 + 0x3f) != '\x01'))))
  {
    local_90 = *(uint **)(lVar15 + 0x20);
    puVar39 = local_90 + 2;
    local_50 = (ulonglong)*local_90;
    if (0 < (int)*local_90) {
      lVar10 = 0;
      do {
        puVar12 = *(uint **)((longlong)puVar39 + lVar10);
        if ((byte)*puVar12 != 0xa6) goto LAB_14007d607;
        lVar10 = lVar10 + 0x20;
      } while (local_50 * 0x20 != lVar10);
      if (lVar15 == 0) goto LAB_14007d607;
    }
    if (local_78[0xc] == 0) {
      uVar40 = 0xffff8000;
    }
    else {
      plVar23 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
      uVar40 = 0xffffffff;
      do {
        uVar40 = uVar40 + 1;
        lVar15 = *plVar23;
        plVar23 = plVar23 + 4;
      } while (lVar15 != local_78[0xc]);
    }
    puVar17 = (ulonglong *)param_1[0x14];
    if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
      puVar17 = param_1;
    }
    uVar26 = *(uint *)((longlong)puVar17 + 0x74);
    puVar13 = (undefined8 *)(ulonglong)uVar26;
    uVar31 = 1 << ((byte)uVar40 & 0x1f);
    puVar12 = (uint *)(ulonglong)uVar31;
    puVar36 = param_1;
    if ((uVar26 >> (uVar40 & 0x1f) & 1) == 0) {
      uVar26 = uVar26 | uVar31;
      puVar13 = (undefined8 *)(ulonglong)uVar26;
      *(uint *)((longlong)puVar17 + 0x74) = uVar26;
      if (uVar40 != 1) goto LAB_14007e4e8;
      FUN_140020ab0((longlong *)puVar17);
      puVar36 = param_1;
    }
    else if (uVar40 != 1) {
LAB_14007e4e8:
      if (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)(int)uVar40 * 0x20)
                   + 0x11) != '\0') {
        puVar12 = (uint *)(ulonglong)*(uint *)(local_78 + 5);
        puVar13 = (undefined8 *)(ulonglong)uVar40;
        puVar36 = (ulonglong *)0x0;
        FUN_1400745f0((longlong *)param_1,uVar40,*(uint *)(local_78 + 5),'\0',*local_78);
      }
    }
    local_80 = CONCAT44(local_80._4_4_,uVar40);
    local_88 = puVar39;
    if ((uint)local_50 != 1) {
      if (0 < (int)(uint)local_50) goto LAB_14007e592;
LAB_14007e69a:
      plVar23 = (longlong *)local_78[2];
      if (plVar23 != (longlong *)0x0) {
        puVar12 = (uint *)(-1L << ((byte)local_50 & 0x3f));
        puVar39 = local_88;
        local_90 = puVar12;
        do {
          uVar2 = *(ushort *)(plVar23 + 0xc);
          if (((((int)(uint)local_50 <= (int)(uint)uVar2) && (uVar2 < 0x3f)) && (plVar23[9] == 0))
             && (((uint)param_3 < 4 ||
                 (((int)(uint)*(ushort *)((longlong)plVar23 + 0x5e) <= (int)(uint)local_50 &&
                  ((uVar2 <= (uint)local_50 || (*(char *)((longlong)plVar23 + 0x62) != '\0'))))))))
          {
            puVar32 = puVar12;
            if (0 < (int)(uint)local_50) {
              uVar16 = 0;
              puVar13 = (undefined8 *)0x0;
              local_60 = plVar23;
              do {
                pbVar28 = *(byte **)(local_70 + 0x10);
                bVar35 = *pbVar28;
                bVar20 = bVar35;
                if (bVar35 == 0xaf) {
                  bVar20 = pbVar28[2];
                }
                pbVar14 = pbVar28;
                if (bVar20 == 0xb0) {
LAB_14007e76d:
                  if (1 < **(int **)(pbVar14 + 0x20)) {
                    if ((bVar35 == 0x89) || (pbVar28[2] == 0x89)) {
                      pbVar28 = *(byte **)(pbVar28 + 0x20);
                    }
                    pbVar28 = *(byte **)(*(longlong *)(pbVar28 + 0x20) + 8 + uVar16 * 0x20);
                  }
                }
                else if (bVar20 == 0x89) {
                  pbVar14 = *(byte **)(pbVar28 + 0x20);
                  goto LAB_14007e76d;
                }
                pbVar14 = *(byte **)(puVar39 + uVar16 * 8);
                local_78 = puVar13;
                if ((pbVar28[5] & 1) == 0) {
                  pbVar27 = pbVar14;
                  if (((pbVar14 != (byte *)0x0) && ((pbVar14[5] & 1) != 0)) ||
                     (plVar23 = FUN_140055ee0((ulonglong *)local_48,pbVar28),
                     plVar23 == (longlong *)0x0)) goto LAB_14007e7ca;
                }
                else {
                  pbVar27 = pbVar28;
LAB_14007e7ca:
                  plVar23 = FUN_140055ee0((ulonglong *)local_48,pbVar27);
                }
                uVar38 = 0;
LAB_14007e7f5:
                puVar13 = local_78;
                puVar39 = local_88;
                if (*(short *)(local_60[1] + uVar38 * 2) != *(short *)(pbVar14 + 0x30))
                goto LAB_14007e7e7;
                if (plVar23 != (longlong *)0x0) {
                  puVar36 = (ulonglong *)*plVar23;
                  lVar15 = 0;
                  do {
                    bVar35 = *(byte *)((longlong)puVar36 + lVar15);
                    bVar20 = *(byte *)(*(longlong *)(local_60[8] + uVar38 * 8) + lVar15);
                    if (bVar35 == bVar20) {
                      if ((ulonglong)bVar35 == 0) break;
                    }
                    else if ((&DAT_1400fd2b0)[bVar35] != (&DAT_1400fd2b0)[bVar20])
                    goto LAB_14007e7e7;
                    lVar15 = lVar15 + 1;
                  } while( true );
                }
                if (((uint)local_50 == (int)uVar38) ||
                   (((ulonglong)local_78 >> (uVar38 & 0x3f) & 1) != 0)) break;
                if (param_5 != 0) {
                  *(int *)(param_5 + uVar16 * 4) = (int)uVar38;
                }
                puVar13 = (undefined8 *)((ulonglong)local_78 | 1L << ((byte)uVar38 & 0x3f));
                uVar16 = uVar16 + 1;
              } while (uVar16 != local_50);
LAB_14007e6d8:
              puVar12 = (uint *)((ulonglong)puVar13 ^ (ulonglong)local_90);
              plVar23 = local_60;
              puVar32 = local_90;
              param_2 = local_70;
            }
            bVar41 = puVar12 == (uint *)0xffffffffffffffff;
            puVar12 = puVar32;
            if (bVar41) {
              iVar8 = (int)local_68[0x13];
              if (iVar8 < *(int *)((longlong)local_68 + 0x9c)) {
                lVar10 = (longlong)iVar8;
                *(int *)(local_68 + 0x13) = iVar8 + 1;
                lVar15 = local_68[0x12];
                *(undefined1 *)(lVar15 + lVar10 * 0x18) = 0x11;
                puVar13 = (undefined8 *)(lVar15 + 1 + lVar10 * 0x18);
                *puVar13 = 0;
                puVar13[1] = 0;
                *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
              }
              else {
                iVar8 = FUN_1400535b0((longlong)local_68,0x11,0,0,0);
              }
              FUN_14007d180(local_48,'\0',"USING INDEX %s FOR IN-OPERATOR",*plVar23);
              lVar15 = plVar23[0xb];
              iVar42 = (int)local_68[0x13];
              lVar10 = (longlong)iVar42;
              if (iVar42 < *(int *)((longlong)local_68 + 0x9c)) {
                *(int *)(local_68 + 0x13) = iVar42 + 1;
                lVar7 = local_68[0x12];
                *(undefined4 *)(lVar7 + lVar10 * 0x18) = 100;
                *(uint *)(lVar7 + 4 + lVar10 * 0x18) = uVar3;
                *(int *)(lVar7 + 8 + lVar10 * 0x18) = (int)lVar15;
                *(int *)(lVar7 + 0xc + lVar10 * 0x18) = (int)local_80;
                *(undefined8 *)(lVar7 + 0x10 + lVar10 * 0x18) = 0;
              }
              else {
                FUN_1400535b0((longlong)local_68,100,uVar3,(int)lVar15,(int)local_80);
              }
              plVar11 = (longlong *)local_48[2];
              piVar18 = FUN_140074710((ulonglong *)local_48,(longlong)plVar23);
              if (piVar18 != (int *)0x0) {
                if (*(char *)(*plVar11 + 99) == '\0') {
                  lVar15 = plVar11[0x12];
                  lVar10 = plVar11[0x13];
                  *(undefined1 *)(lVar15 + -0x17 + (longlong)(int)lVar10 * 0x18) = 0xf7;
                  *(int **)(lVar15 + -8 + (longlong)(int)lVar10 * 0x18) = piVar18;
                }
                else if ((*(longlong *)(*plVar11 + 0x300) == 0) &&
                        (*piVar18 = *piVar18 + -1, *piVar18 == 0)) {
                  lVar15 = *(longlong *)(piVar18 + 4);
                  if (lVar15 == 0) {
LAB_14007eb2d:
                    if (DAT_14011ca28 != 0) {
                      iVar42 = (*DAT_14011ca60)(piVar18);
                      DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
                      DAT_14011e7e8 = DAT_14011e7e8 + -1;
                    }
                    (*DAT_14011ca50)(piVar18);
                  }
                  else if (*(longlong *)(lVar15 + 0x300) == 0) {
                    if (*(int **)(lVar15 + 0x1f0) <= piVar18) goto LAB_14007eb2d;
                    if (piVar18 < *(int **)(lVar15 + 0x1e0)) {
                      if (piVar18 < *(int **)(lVar15 + 0x1e8)) goto LAB_14007eb2d;
                      *(undefined8 *)piVar18 = *(undefined8 *)(lVar15 + 0x1c8);
                      *(int **)(lVar15 + 0x1c8) = piVar18;
                    }
                    else {
                      *(undefined8 *)piVar18 = *(undefined8 *)(lVar15 + 0x1d8);
                      *(int **)(lVar15 + 0x1d8) = piVar18;
                    }
                  }
                  else {
                    FUN_14001cf80(lVar15,(ulonglong)piVar18);
                  }
                }
              }
              bVar35 = *(byte *)plVar23[7];
              if (param_4 != (ulonglong *)0x0) {
                iVar42 = *(int *)(local_48 + 7) + 1;
                *(int *)(local_48 + 7) = iVar42;
                *(int *)param_4 = iVar42;
                if ((uint)local_50 == 1) {
                  FUN_14007ec70(local_68,uVar3,iVar42);
                }
              }
              if (*(char *)(*local_68 + 99) == '\0') {
                iVar42 = (int)local_68[0x13] + -1;
                if (-1 < iVar8) {
                  iVar42 = iVar8;
                }
                puVar22 = (undefined1 *)((longlong)iVar42 * 0x18 + local_68[0x12]);
              }
              else {
                puVar22 = &DAT_14011eb68;
              }
              iVar8 = bVar35 + 3;
              *(int *)(puVar22 + 8) = (int)local_68[0x13];
              param_2 = local_70;
              goto LAB_14007e2d8;
            }
          }
          plVar23 = (longlong *)plVar23[5];
        } while (plVar23 != (longlong *)0x0);
      }
      goto LAB_14007d607;
    }
    if (-1 < *(short *)(*(longlong *)puVar39 + 0x30)) {
LAB_14007e592:
      pcVar37 = *(char **)(param_2 + 0x10);
      local_60 = (longlong *)CONCAT71(local_60._1_7_,*pcVar37);
      lVar15 = 8;
      uVar16 = 1;
      do {
        cVar19 = (char)local_60;
        if ((char)local_60 == -0x51) {
          cVar19 = pcVar37[2];
        }
        pcVar34 = pcVar37;
        pcVar24 = pcVar37;
        if (cVar19 == -0x50) {
LAB_14007e5cf:
          if (1 < **(int **)(pcVar34 + 0x20)) {
            if (((char)local_60 == -0x77) || (pcVar34 = pcVar37, pcVar37[2] == -0x77)) {
              pcVar34 = *(char **)(pcVar37 + 0x20);
            }
            pcVar24 = *(char **)(*(longlong *)(pcVar34 + 0x20) + lVar15);
          }
        }
        else if (cVar19 == -0x77) {
          pcVar34 = *(char **)(pcVar37 + 0x20);
          goto LAB_14007e5cf;
        }
        sVar1 = *(short *)(*(longlong *)((longlong)local_90 + lVar15) + 0x30);
        bVar35 = 0x44;
        if ((-1 < (longlong)sVar1) &&
           (puVar13 = local_78, sVar1 < *(short *)((longlong)local_78 + 0x36))) {
          puVar13 = (undefined8 *)local_78[1];
          bVar35 = *(byte *)((longlong)puVar13 + (longlong)sVar1 * 0x18 + 0xc);
        }
        puVar39 = FUN_14007bd30(pcVar24,puVar13,puVar12,puVar36);
        bVar20 = (byte)puVar39;
        if (((char)bVar35 < 'A') || ((char)bVar20 < 'A')) {
          if ((char)bVar20 < 'A') {
            bVar20 = bVar35;
          }
          bVar20 = bVar20 | 0x40;
        }
        else {
          bVar20 = (0x42 < bVar20) * '\x02' | 0x41;
          if (0x42 < bVar35) {
            bVar20 = 0x43;
          }
        }
        bVar41 = (byte)(bVar20 + 0xbf) < 2;
        if (local_50 <= uVar16) break;
        lVar15 = lVar15 + 0x20;
        uVar16 = uVar16 + 1;
      } while ('B' < (char)bVar35 || bVar41);
      param_2 = local_70;
      if ('B' >= (char)bVar35 && !bVar41) goto LAB_14007d607;
      goto LAB_14007e69a;
    }
    iVar8 = (int)local_68[0x13];
    if (iVar8 < *(int *)((longlong)local_68 + 0x9c)) {
      lVar10 = (longlong)iVar8;
      *(int *)(local_68 + 0x13) = iVar8 + 1;
      lVar15 = local_68[0x12];
      *(undefined1 *)(lVar15 + lVar10 * 0x18) = 0x11;
      *(undefined1 (*) [16])(lVar15 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
      *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
    }
    else {
      iVar8 = FUN_1400535b0((longlong)local_68,0x11,0,0,0);
    }
    ppuVar29 = local_48;
    puVar13 = local_78;
    FUN_1400741f0((ulonglong *)local_48,uVar3,(int)local_80,local_78,100);
    FUN_14007d180(ppuVar29,'\0',"USING ROWID SEARCH ON TABLE %s FOR IN-OPERATOR",*puVar13);
    if (*(char *)(*local_68 + 99) == '\0') {
      iVar42 = (int)local_68[0x13] + -1;
      if (-1 < iVar8) {
        iVar42 = iVar8;
      }
      puVar22 = (undefined1 *)((longlong)iVar42 * 0x18 + local_68[0x12]);
    }
    else {
      puVar22 = &DAT_14011eb68;
    }
    *(int *)(puVar22 + 8) = (int)local_68[0x13];
    iVar8 = 1;
    param_2 = local_70;
  }
  else {
LAB_14007d607:
    if ((((ulonglong)param_3 & 1) != 0) && ((*(byte *)(param_2 + 5) & 8) == 0)) {
      uVar6 = *(undefined8 *)(param_2 + 0x10);
      *(undefined8 *)(param_2 + 0x10) = 0;
      local_9c = 1;
      local_b8 = 0x4007bef0;
      uStack_b4 = 1;
      local_b0 = 0x4007c060;
      uStack_ac = 1;
      local_98 = 0;
      FUN_14007c080((longlong)local_c0,param_2);
      *(undefined8 *)(param_2 + 0x10) = uVar6;
      iVar8 = 5;
      if ((local_9c == 0) || (**(int **)(param_2 + 0x20) < 3)) goto LAB_14007e2d8;
    }
    ppuVar29 = local_48;
    local_78 = (undefined8 *)CONCAT44(local_78._4_4_,*(undefined4 *)(local_48 + 0x17));
    if ((uint)param_3 < 4) {
      if (param_4 == (ulonglong *)0x0) goto LAB_14007d6a2;
      iVar8 = *(int *)(local_48 + 7) + 1;
      *(int *)(local_48 + 7) = iVar8;
      local_90 = (uint *)CONCAT44(local_90._4_4_,iVar8);
      *(int *)param_4 = iVar8;
    }
    else {
      *(undefined4 *)(local_48 + 0x17) = 0;
LAB_14007d6a2:
      local_90 = (uint *)((ulonglong)local_90._4_4_ << 0x20);
    }
    plVar23 = (longlong *)local_48[2];
    uVar40 = *(uint *)(param_2 + 4);
    iVar8 = 0;
    if (((uVar40 & 0x20) == 0) && (*(int *)(local_48 + 8) == 0)) {
      if ((uVar40 & 0x2000000) == 0) {
        *(uint *)(param_2 + 4) = uVar40 | 0x2000000;
        uVar40 = *(int *)(local_48 + 7) + 1;
        puVar36 = (ulonglong *)(ulonglong)uVar40;
        *(uint *)(local_48 + 7) = uVar40;
        *(uint *)(param_2 + 0x44) = uVar40;
        iVar8 = (int)plVar23[0x13];
        lVar15 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)plVar23 + 0x9c)) {
          iVar8 = iVar8 + 1;
          *(int *)(plVar23 + 0x13) = iVar8;
          lVar10 = plVar23[0x12];
          *(undefined8 *)(lVar10 + lVar15 * 0x18) = 0x46;
          *(uint *)(lVar10 + 8 + lVar15 * 0x18) = uVar40;
          *(undefined4 *)(lVar10 + 0xc + lVar15 * 0x18) = 0;
          *(undefined8 *)(lVar10 + 0x10 + lVar15 * 0x18) = 0;
        }
        else {
          puVar12 = (uint *)0x0;
          iVar8 = FUN_1400535b0((longlong)plVar23,0x46,0,uVar40,0);
          iVar8 = iVar8 + 1;
        }
        *(int *)(param_2 + 0x40) = iVar8;
        iVar8 = (int)plVar23[0x13];
        if (iVar8 < *(int *)((longlong)plVar23 + 0x9c)) {
          lVar10 = (longlong)iVar8;
          *(int *)(plVar23 + 0x13) = iVar8 + 1;
          lVar15 = plVar23[0x12];
          *(undefined1 *)(lVar15 + lVar10 * 0x18) = 0x11;
          *(undefined1 (*) [16])(lVar15 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
          *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          puVar12 = (uint *)0x0;
          puVar36 = (ulonglong *)0x0;
          iVar8 = FUN_1400535b0((longlong)plVar23,0x11,0,0,0);
        }
        goto LAB_14007d6c1;
      }
      iVar8 = (int)plVar23[0x13];
      if (iVar8 < *(int *)((longlong)plVar23 + 0x9c)) {
        lVar10 = (longlong)iVar8;
        *(int *)(plVar23 + 0x13) = iVar8 + 1;
        lVar15 = plVar23[0x12];
        *(undefined1 *)(lVar15 + lVar10 * 0x18) = 0x11;
        *(undefined1 (*) [16])(lVar15 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        iVar8 = FUN_1400535b0((longlong)plVar23,0x11,0,0,0);
      }
      if ((*(byte *)(param_2 + 5) & 8) != 0) {
        FUN_14007d180(local_48,'\0',"REUSE LIST SUBQUERY %d",
                      (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x20) + 0x10));
      }
      uVar5 = *(undefined4 *)(param_2 + 0x40);
      uVar4 = *(undefined4 *)(param_2 + 0x44);
      iVar42 = (int)plVar23[0x13];
      lVar15 = (longlong)iVar42;
      if (iVar42 < *(int *)((longlong)plVar23 + 0x9c)) {
        *(int *)(plVar23 + 0x13) = iVar42 + 1;
        lVar10 = plVar23[0x12];
        *(undefined4 *)(lVar10 + lVar15 * 0x18) = 0xc;
        *(undefined4 *)(lVar10 + 4 + lVar15 * 0x18) = uVar4;
        *(undefined4 *)(lVar10 + 8 + lVar15 * 0x18) = uVar5;
        *(undefined4 *)(lVar10 + 0xc + lVar15 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar15 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar23,0xc,uVar4,uVar5,0);
      }
      uVar5 = *(undefined4 *)(param_2 + 0x2c);
      iVar42 = (int)plVar23[0x13];
      lVar15 = (longlong)iVar42;
      if (iVar42 < *(int *)((longlong)plVar23 + 0x9c)) {
        *(int *)(plVar23 + 0x13) = iVar42 + 1;
        lVar10 = plVar23[0x12];
        *(undefined4 *)(lVar10 + lVar15 * 0x18) = 0x70;
        *(uint *)(lVar10 + 4 + lVar15 * 0x18) = uVar3;
        *(undefined4 *)(lVar10 + 8 + lVar15 * 0x18) = uVar5;
        *(undefined4 *)(lVar10 + 0xc + lVar15 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar15 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar23,0x70,uVar3,uVar5,0);
      }
      if (*(char *)(*plVar23 + 99) == '\0') {
        iVar42 = (int)plVar23[0x13] + -1;
        if (-1 < iVar8) {
          iVar42 = iVar8;
        }
        puVar22 = (undefined1 *)((longlong)iVar42 * 0x18 + plVar23[0x12]);
      }
      else {
        puVar22 = &DAT_14011eb68;
      }
      *(int *)(puVar22 + 8) = (int)plVar23[0x13];
      ppuVar29 = local_48;
    }
    else {
LAB_14007d6c1:
      pbVar28 = *(byte **)(param_2 + 0x10);
      bVar35 = *pbVar28;
      if (bVar35 == 0xaf) {
        bVar35 = pbVar28[2];
      }
      pbVar14 = pbVar28;
      if (bVar35 == 0xb0) {
LAB_14007d6ec:
        uVar40 = **(uint **)(pbVar14 + 0x20);
      }
      else {
        uVar40 = 1;
        if (bVar35 == 0x89) {
          pbVar14 = *(byte **)(pbVar28 + 0x20);
          goto LAB_14007d6ec;
        }
      }
      *(uint *)(local_70 + 0x2c) = uVar3;
      iVar42 = (int)plVar23[0x13];
      local_50 = CONCAT44(local_50._4_4_,iVar8);
      if (iVar42 < *(int *)((longlong)plVar23 + 0x9c)) {
        local_88 = (uint *)CONCAT44(local_88._4_4_,iVar42);
        lVar10 = (longlong)iVar42;
        *(int *)(plVar23 + 0x13) = iVar42 + 1;
        lVar15 = plVar23[0x12];
        *(undefined4 *)(lVar15 + lVar10 * 0x18) = 0x73;
        *(uint *)(lVar15 + 4 + lVar10 * 0x18) = uVar3;
        *(uint *)(lVar15 + 8 + lVar10 * 0x18) = uVar40;
        *(undefined4 *)(lVar15 + 0xc + lVar10 * 0x18) = 0;
        *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
        puVar33 = puVar12;
      }
      else {
        puVar36 = (ulonglong *)(ulonglong)uVar40;
        iVar8 = FUN_1400535b0((longlong)plVar23,0x73,uVar3,uVar40,0);
        local_88 = (uint *)CONCAT44(local_88._4_4_,iVar8);
      }
      puVar21 = *ppuVar29;
      puVar39 = (uint *)(longlong)(int)(uVar40 * 9 + 1);
      puVar12 = puVar39 + 10;
      plVar11 = FUN_14001cfd0((longlong)puVar21,(ulonglong)puVar12);
      if (plVar11 == (longlong *)0x0) {
        if ((puVar21[99] == '\0') && (puVar21[100] == '\0')) {
          puVar21[99] = 1;
          if (0 < *(int *)(puVar21 + 0xe4)) {
            *(undefined4 *)(puVar21 + 0x198) = 1;
          }
          *(int *)(puVar21 + 0x1a0) = *(int *)(puVar21 + 0x1a0) + 1;
          *(undefined2 *)(puVar21 + 0x1a4) = 0;
          if (*(longlong *)(puVar21 + 0x160) != 0) {
            *(undefined4 *)(*(longlong *)(puVar21 + 0x160) + 0x18) = 7;
          }
        }
      }
      else {
        plVar11[3] = (longlong)(plVar11 + (longlong)(int)(uVar40 + 1) + 4);
        *(short *)((longlong)plVar11 + 6) = (short)uVar40;
        *(short *)(plVar11 + 1) = (short)(uVar40 + 1);
        *(undefined *)((longlong)plVar11 + 4) = puVar21[0x60];
        plVar11[2] = (longlong)puVar21;
        *(undefined4 *)plVar11 = 1;
        puVar12 = (uint *)0x0;
        FUN_1400d1de0((undefined1 (*) [16])(plVar11 + 5),0,(ulonglong)puVar39);
        puVar33 = puVar39;
      }
      ppuVar29 = local_48;
      piVar18 = *(int **)(local_70 + 0x20);
      local_60 = plVar11;
      if ((*(byte *)(local_70 + 5) & 8) == 0) {
        if (piVar18 == (int *)0x0) {
LAB_14007e096:
          ppuVar29 = local_48;
          goto LAB_14007e0a5;
        }
        puVar12 = FUN_14007bd30((char *)pbVar28,puVar12,puVar33,puVar36);
        ppuVar29 = local_48;
        local_51 = (char)puVar12;
        cVar19 = 'A';
        if (local_51 < 'A') {
LAB_14007d842:
          local_51 = cVar19;
        }
        else {
          cVar19 = 'C';
          if (local_51 == 'E') goto LAB_14007d842;
        }
        if (plVar11 != (longlong *)0x0) {
          puVar13 = FUN_140055ee0((ulonglong *)local_48,*(byte **)(local_70 + 0x10));
          plVar11[4] = (longlong)puVar13;
        }
        cVar19 = *(char *)((longlong)ppuVar29 + 0x1f);
        if (cVar19 == '\0') {
          uVar40 = *(int *)(ppuVar29 + 7) + 1;
          *(uint *)(ppuVar29 + 7) = uVar40;
LAB_14007da2f:
          iVar42 = *(int *)(ppuVar29 + 7) + 1;
          *(int *)(ppuVar29 + 7) = iVar42;
        }
        else {
          bVar35 = cVar19 - 1;
          *(byte *)((longlong)ppuVar29 + 0x1f) = bVar35;
          uVar40 = *(uint *)((longlong)ppuVar29 + (ulonglong)bVar35 * 4 + 200);
          if (bVar35 == 0) goto LAB_14007da2f;
          *(byte *)((longlong)ppuVar29 + 0x1f) = cVar19 - 2U;
          iVar42 = *(int *)((longlong)ppuVar29 + (ulonglong)(byte)(cVar19 - 2U) * 4 + 200);
        }
        if (0 < *piVar18) {
          piVar30 = piVar18 + 2;
          iVar8 = *piVar18 + 1;
          do {
            pbVar28 = *(byte **)piVar30;
            if ((uint)local_50 == 0) {
LAB_14007daf9:
              local_50 = local_50 & 0xffffffff00000000;
            }
            else {
              local_9c = 1;
              local_b8 = 0x4007bef0;
              uStack_b4 = 1;
              local_b0 = 0x4007c060;
              uStack_ac = 1;
              local_98 = 0;
              if ((pbVar28 != (byte *)0x0) &&
                 (FUN_14007c080((longlong)local_c0,(longlong)pbVar28), local_9c == 0)) {
                if (*(char *)(*plVar23 + 99) == '\0') {
                  local_80 = plVar23[0x12];
                  lVar15 = (longlong)(int)(uint)local_50;
                  FUN_14002fc30(*plVar23,(int)*(char *)(local_80 + 1 + lVar15 * 0x18),
                                *(longlong **)(local_80 + 0x10 + lVar15 * 0x18));
                  *(undefined8 *)(local_80 + 0x10 + lVar15 * 0x18) = 0;
                  *(undefined2 *)(local_80 + lVar15 * 0x18) = 0xb3;
                }
                *(byte *)(local_70 + 7) = *(byte *)(local_70 + 7) & 0xfd;
                goto LAB_14007daf9;
              }
            }
            if (local_48[2] != (undefined *)0x0) {
              uVar16 = FUN_140074a40((ulonglong *)local_48,pbVar28,(ulonglong)uVar40);
              uVar26 = (uint)uVar16;
              if (uVar26 != uVar40) {
                if ((pbVar28 == (byte *)0x0) || (uVar25 = 0x4e, (pbVar28[6] & 0x20) == 0)) {
                  uVar25 = 0x4f;
                }
                puVar21 = local_48[2];
                iVar9 = *(int *)(puVar21 + 0x98);
                lVar15 = (longlong)iVar9;
                if (iVar9 < *(int *)(puVar21 + 0x9c)) {
                  *(int *)(puVar21 + 0x98) = iVar9 + 1;
                  lVar10 = *(longlong *)(puVar21 + 0x90);
                  *(undefined1 *)(lVar10 + lVar15 * 0x18) = uVar25;
                  *(undefined2 *)(lVar10 + 2 + lVar15 * 0x18) = 0;
                  *(uint *)(lVar10 + 4 + lVar15 * 0x18) = uVar26;
                  *(uint *)(lVar10 + 8 + lVar15 * 0x18) = uVar40;
                  *(undefined4 *)(lVar10 + 0xc + lVar15 * 0x18) = 0;
                  *(undefined8 *)(lVar10 + 0x10 + lVar15 * 0x18) = 0;
                  *(undefined1 *)(lVar10 + 1 + lVar15 * 0x18) = 0;
                }
                else {
                  FUN_1400535b0((longlong)puVar21,uVar25,uVar26,uVar40,0);
                }
              }
            }
            iVar9 = (int)plVar23[0x13];
            if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
              lVar10 = (longlong)iVar9;
              *(int *)(plVar23 + 0x13) = iVar9 + 1;
              lVar15 = plVar23[0x12];
              *(undefined4 *)(lVar15 + lVar10 * 0x18) = 0x5f;
              *(uint *)(lVar15 + 4 + lVar10 * 0x18) = uVar40;
              *(undefined4 *)(lVar15 + 8 + lVar10 * 0x18) = 1;
              *(int *)(lVar15 + 0xc + lVar10 * 0x18) = iVar42;
              *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
            }
            else {
              iVar9 = FUN_1400535b0((longlong)plVar23,0x5f,uVar40,1,iVar42);
            }
            if (*(char *)(*plVar23 + 99) == '\0') {
              if (iVar9 < 0) {
                iVar9 = (int)plVar23[0x13] + -1;
              }
              FUN_1400537b0(plVar23,(longlong)iVar9 * 0x18 + plVar23[0x12],(longlong *)&local_51,1);
            }
            iVar9 = (int)plVar23[0x13];
            if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
              lVar10 = (longlong)iVar9;
              *(int *)(plVar23 + 0x13) = iVar9 + 1;
              lVar15 = plVar23[0x12];
              *(undefined4 *)(lVar15 + lVar10 * 0x18) = 0x88;
              *(uint *)(lVar15 + 4 + lVar10 * 0x18) = uVar3;
              *(int *)(lVar15 + 8 + lVar10 * 0x18) = iVar42;
              *(uint *)(lVar15 + 0xc + lVar10 * 0x18) = uVar40;
              *(undefined8 *)(lVar15 + 0x10 + lVar10 * 0x18) = 0;
            }
            else {
              iVar9 = FUN_1400535b0((longlong)plVar23,0x88,uVar3,iVar42,uVar40);
            }
            if (*(char *)(*plVar23 + 99) == '\0') {
              lVar15 = plVar23[0x12];
              *(undefined1 *)(lVar15 + 1 + (longlong)iVar9 * 0x18) = 0xfd;
              *(undefined4 *)(lVar15 + 0x10 + (longlong)iVar9 * 0x18) = 1;
            }
            piVar30 = piVar30 + 8;
            iVar8 = iVar8 + -1;
          } while (1 < iVar8);
        }
        if (uVar40 != 0) {
          bVar35 = *(byte *)((longlong)local_48 + 0x1f);
          if ((ulonglong)bVar35 < 8) {
            *(byte *)((longlong)local_48 + 0x1f) = bVar35 + 1;
            *(uint *)((longlong)local_48 + (ulonglong)bVar35 * 4 + 200) = uVar40;
          }
        }
        ppuVar29 = local_48;
        iVar8 = (uint)local_50;
        puVar12 = local_88;
        param_2 = local_70;
        plVar11 = local_60;
        if (iVar42 != 0) {
          bVar35 = *(byte *)((longlong)local_48 + 0x1f);
          if ((ulonglong)bVar35 < 8) {
            *(byte *)((longlong)local_48 + 0x1f) = bVar35 + 1;
            *(int *)((longlong)local_48 + (ulonglong)bVar35 * 4 + 200) = iVar42;
          }
        }
      }
      else {
        puVar12 = *(uint **)(piVar18 + 8);
        pcVar37 = "";
        if ((uint)local_50 == 0) {
          pcVar37 = "CORRELATED ";
        }
        pcVar34 = "%sLIST SUBQUERY %d";
        FUN_14007d180(local_48,'\x01',"%sLIST SUBQUERY %d",pcVar37);
        if (*puVar12 == uVar40) {
          local_c0[0] = 0xb;
          local_b8 = 0;
          local_a8 = (byte *)0x0;
          uStack_b4 = 0;
          local_b0 = 0;
          local_bc = uVar3;
          local_a8 = FUN_14007d2d0((longlong *)ppuVar29,local_70,pcVar34,pcVar37);
          piVar18[2] = 0;
          local_80 = local_80 & 0xffffffff00000000;
          pbVar14 = (byte *)FUN_14007ee00((longlong)*ppuVar29,(undefined1 *)piVar18,0);
          puVar21 = *ppuVar29;
          if (puVar21[99] == '\0') {
            uVar16 = FUN_14005fa20(ppuVar29,pbVar14,local_c0,(ulonglong)pcVar37);
            local_80 = CONCAT44(local_80._4_4_,(int)CONCAT71((int7)(uVar16 >> 8),(int)uVar16 == 0));
            puVar21 = *local_48;
            ppuVar29 = local_48;
          }
          if (pbVar14 != (byte *)0x0) {
            FUN_140050200((longlong)puVar21,(undefined8 *)pbVar14,1);
            puVar21 = *ppuVar29;
          }
          plVar11 = local_60;
          pbVar14 = local_a8;
          if (local_a8 != (byte *)0x0) {
            if (puVar21 == (undefined *)0x0) {
LAB_14007df9f:
              if (DAT_14011ca28 != 0) {
                iVar8 = (*DAT_14011ca60)(local_a8);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(pbVar14);
            }
            else if (*(longlong *)(puVar21 + 0x300) == 0) {
              if (*(byte **)(puVar21 + 0x1f0) <= local_a8) goto LAB_14007df9f;
              if (local_a8 < *(byte **)(puVar21 + 0x1e0)) {
                if (local_a8 < *(byte **)(puVar21 + 0x1e8)) goto LAB_14007df9f;
                *(undefined8 *)local_a8 = *(undefined8 *)(puVar21 + 0x1c8);
                *(byte **)(puVar21 + 0x1c8) = local_a8;
              }
              else {
                *(undefined8 *)local_a8 = *(undefined8 *)(puVar21 + 0x1d8);
                *(byte **)(puVar21 + 0x1d8) = local_a8;
              }
            }
            else {
              FUN_14001cf80((longlong)puVar21,(ulonglong)local_a8);
            }
          }
          if ((char)local_80 != '\0') {
            if (0 < (int)uVar40) {
              lVar15 = 0;
              do {
                bVar35 = *pbVar28;
                bVar20 = bVar35;
                if (bVar35 == 0xaf) {
                  bVar20 = pbVar28[2];
                }
                pbVar14 = pbVar28;
                pbVar27 = pbVar28;
                if (bVar20 == 0xb0) {
LAB_14007e03e:
                  if (1 < **(int **)(pbVar14 + 0x20)) {
                    if ((bVar35 == 0x89) || (pbVar14 = pbVar28, pbVar28[2] == 0x89)) {
                      pbVar14 = *(byte **)(pbVar28 + 0x20);
                    }
                    pbVar27 = *(byte **)(*(longlong *)(pbVar14 + 0x20) + 8 + lVar15 * 4);
                  }
                }
                else if (bVar20 == 0x89) {
                  pbVar14 = *(byte **)(pbVar28 + 0x20);
                  goto LAB_14007e03e;
                }
                if ((pbVar27[5] & 1) == 0) {
                  pbVar14 = *(byte **)(puVar12 + lVar15 + 2);
                  if (((pbVar14 != (byte *)0x0) && ((pbVar14[5] & 1) != 0)) ||
                     (puVar13 = FUN_140055ee0((ulonglong *)local_48,pbVar27),
                     puVar13 == (undefined8 *)0x0)) goto LAB_14007dff3;
                }
                else {
                  pbVar14 = pbVar27;
LAB_14007dff3:
                  puVar13 = FUN_140055ee0((ulonglong *)local_48,pbVar14);
                }
                *(undefined8 **)((longlong)local_60 + lVar15 + 0x20) = puVar13;
                lVar15 = lVar15 + 8;
              } while ((ulonglong)uVar40 * 8 != lVar15);
            }
            goto LAB_14007e096;
          }
          FUN_14002fee0((int *)plVar11);
          ppuVar29 = local_48;
          param_2 = local_70;
          goto LAB_14007e2b5;
        }
LAB_14007e0a5:
        iVar8 = (uint)local_50;
        puVar12 = local_88;
        param_2 = local_70;
        plVar11 = local_60;
      }
      local_88 = puVar12;
      local_70 = param_2;
      local_60 = plVar11;
      if (plVar11 != (longlong *)0x0) {
        if (*(char *)(*plVar23 + 99) == '\0') {
          local_88._0_4_ = (int)puVar12;
          if ((int)local_88 < 0) {
            local_88._0_4_ = (int)plVar23[0x13] + -1;
          }
          lVar15 = plVar23[0x12] + (longlong)(int)local_88 * 0x18;
          if (*(char *)(plVar23[0x12] + 1 + (longlong)(int)local_88 * 0x18) == '\0') {
            *(longlong **)(lVar15 + 0x10) = plVar11;
            *(undefined1 *)(lVar15 + 1) = 0xf7;
          }
          else {
            FUN_1400537b0(plVar23,lVar15,plVar11,0xfffffff7);
          }
        }
        else if ((*(longlong *)(*plVar23 + 0x300) == 0) &&
                (*(int *)plVar11 = (int)*plVar11 + -1, (int)*plVar11 == 0)) {
          lVar15 = plVar11[2];
          if (lVar15 == 0) {
LAB_14007e19b:
            if (DAT_14011ca28 != 0) {
              iVar42 = (*DAT_14011ca60)(plVar11);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(plVar11);
          }
          else if (*(longlong *)(lVar15 + 0x300) == 0) {
            if (*(longlong **)(lVar15 + 0x1f0) <= plVar11) goto LAB_14007e19b;
            if (plVar11 < *(longlong **)(lVar15 + 0x1e0)) {
              if (plVar11 < *(longlong **)(lVar15 + 0x1e8)) goto LAB_14007e19b;
              *plVar11 = *(longlong *)(lVar15 + 0x1c8);
              *(longlong **)(lVar15 + 0x1c8) = plVar11;
            }
            else {
              *plVar11 = *(longlong *)(lVar15 + 0x1d8);
              *(longlong **)(lVar15 + 0x1d8) = plVar11;
            }
          }
          else {
            FUN_14001cf80(lVar15,(ulonglong)plVar11);
          }
        }
      }
      if (iVar8 != 0) {
        iVar42 = (int)plVar23[0x13];
        if (*(char *)(*plVar23 + 99) == '\0') {
          iVar9 = iVar42 + -1;
          if (-1 < iVar8) {
            iVar9 = iVar8;
          }
          puVar22 = (undefined1 *)((longlong)iVar9 * 0x18 + plVar23[0x12]);
        }
        else {
          puVar22 = &DAT_14011eb68;
        }
        *(int *)(puVar22 + 8) = iVar42;
        uVar5 = *(undefined4 *)(param_2 + 0x44);
        if (iVar42 < *(int *)((longlong)plVar23 + 0x9c)) {
          lVar10 = (longlong)iVar42;
          *(int *)(plVar23 + 0x13) = iVar42 + 1;
          lVar15 = plVar23[0x12];
          *(undefined4 *)(lVar15 + lVar10 * 0x18) = 0x42;
          *(undefined4 *)(lVar15 + 4 + lVar10 * 0x18) = uVar5;
          *(undefined1 (*) [16])(lVar15 + 8 + lVar10 * 0x18) = (undefined1  [16])0x0;
        }
        else {
          FUN_1400535b0((longlong)plVar23,0x42,uVar5,0,0);
        }
        iVar8 = (int)plVar23[0x13] + -1;
        if (*(char *)(*plVar23 + 99) == '\0') {
          iVar42 = *(int *)(param_2 + 0x40) + -1;
          if (*(int *)(param_2 + 0x40) < 1) {
            iVar42 = iVar8;
          }
          puVar22 = (undefined1 *)((longlong)iVar42 * 0x18 + plVar23[0x12]);
        }
        else {
          puVar22 = &DAT_14011eb68;
        }
        *(int *)(puVar22 + 4) = iVar8;
        *(undefined1 *)((longlong)ppuVar29 + 0x1f) = 0;
        *(undefined4 *)(ppuVar29 + 5) = 0;
      }
    }
LAB_14007e2b5:
    if ((int)local_90 != 0) {
      FUN_14007ec70(local_68,uVar3,(int)local_90);
    }
    *(undefined4 *)(ppuVar29 + 0x17) = local_78._0_4_;
    iVar8 = 2;
  }
LAB_14007e2d8:
  if ((param_5 == 0) || (0xfffffffd < iVar8 - 5U)) goto LAB_14007e3bd;
  pcVar37 = *(char **)(param_2 + 0x10);
  cVar19 = *pcVar37;
  if (cVar19 == -0x51) {
    cVar19 = pcVar37[2];
  }
  if (cVar19 == -0x50) {
LAB_14007e324:
    uVar40 = **(uint **)(pcVar37 + 0x20);
    if ((int)uVar40 < 1) goto LAB_14007e3bd;
  }
  else {
    uVar40 = 1;
    if (cVar19 == -0x77) {
      pcVar37 = *(char **)(pcVar37 + 0x20);
      goto LAB_14007e324;
    }
  }
  if (uVar40 < 8) {
    uVar16 = 0;
  }
  else {
    uVar16 = (ulonglong)(uVar40 & 0x7ffffff8);
    iVar8 = 0;
    iVar42 = 1;
    iVar9 = 2;
    iVar43 = 3;
    uVar38 = 0;
    do {
      piVar18 = (int *)(param_5 + uVar38);
      *piVar18 = iVar8;
      piVar18[1] = iVar42;
      piVar18[2] = iVar9;
      piVar18[3] = iVar43;
      piVar18 = (int *)(param_5 + 0x10 + uVar38);
      *piVar18 = iVar8 + 4;
      piVar18[1] = iVar42 + 4;
      piVar18[2] = iVar9 + 4;
      piVar18[3] = iVar43 + 4;
      iVar8 = iVar8 + 8;
      iVar42 = iVar42 + 8;
      iVar9 = iVar9 + 8;
      iVar43 = iVar43 + 8;
      uVar38 = uVar38 + 0x20;
    } while (((ulonglong)uVar40 * 4 & 0xffffffffffffffe0) != uVar38);
    if ((uVar40 & 0x7ffffff8) == uVar40) goto LAB_14007e3bd;
  }
  do {
    *(int *)(param_5 + uVar16 * 4) = (int)uVar16;
    uVar16 = uVar16 + 1;
  } while (uVar40 != uVar16);
LAB_14007e3bd:
  *param_6 = uVar3;
  return;
LAB_14007e7e7:
  uVar38 = uVar38 + 1;
  if (uVar38 == local_50) goto LAB_14007e6d8;
  goto LAB_14007e7f5;
}

