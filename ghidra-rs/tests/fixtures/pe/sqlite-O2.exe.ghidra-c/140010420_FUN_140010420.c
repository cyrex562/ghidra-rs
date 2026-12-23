
uint FUN_140010420(longlong *param_1,longlong **param_2,longlong **param_3,longlong **param_4,
                  longlong **param_5,int param_6,undefined8 *param_7)

{
  byte bVar1;
  char cVar2;
  ushort uVar3;
  undefined4 uVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong lVar7;
  int iVar8;
  uint uVar9;
  uint *puVar10;
  longlong **pplVar11;
  longlong *plVar12;
  undefined8 uVar13;
  longlong lVar14;
  undefined8 *puVar15;
  ulonglong uVar16;
  longlong lVar17;
  char *pcVar18;
  char *pcVar19;
  undefined *puVar20;
  longlong **pplVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  int iVar25;
  longlong **pplVar26;
  longlong *local_230;
  longlong *local_228 [5];
  undefined8 local_1fc;
  undefined2 local_128;
  longlong **local_a0;
  longlong **local_98;
  uint local_8c;
  longlong *local_88;
  uint local_7c;
  longlong *local_78;
  uint *local_70;
  longlong **local_68;
  uint local_5c;
  
  local_78 = (longlong *)0x0;
  *param_7 = 0;
  local_5c = 0;
  pplVar21 = param_4;
  local_a0 = param_2;
  local_98 = param_3;
  if (param_1 == (longlong *)0x0) {
    puVar10 = (uint *)FUN_140002c10(0x38);
  }
  else {
    puVar10 = (uint *)FUN_14001cfd0((longlong)param_1,0x38);
  }
  local_70 = puVar10;
  if (puVar10 == (uint *)0x0) {
    pcVar19 = (char *)0x190;
    pcVar18 = (char *)0x0;
    FUN_1400d1de0((undefined1 (*) [16])&local_230,0,400);
LAB_140010d78:
    uVar23 = 0;
    if (*(char *)((longlong)param_1 + 99) == '\0') {
      *param_7 = puVar10;
      uVar23 = 0;
    }
    else {
LAB_140010de3:
      if (puVar10 != (uint *)0x0) goto LAB_140010dec;
    }
  }
  else {
    local_5c = CONCAT31((int3)(local_5c >> 8),param_6 != 0);
    puVar10[8] = 0;
    puVar10[9] = 0;
    puVar10[10] = 0;
    puVar10[0xb] = 0;
    puVar10[4] = 0;
    puVar10[5] = 0;
    puVar10[6] = 0;
    puVar10[7] = 0;
    puVar10[0] = 0;
    puVar10[1] = 0;
    puVar10[2] = 0;
    puVar10[3] = 0;
    puVar10[0xc] = 0;
    puVar10[0xd] = 0;
    FUN_1400d1de0((undefined1 (*) [16])local_228,0,0x188);
    local_8c = 0;
    local_7c = 0;
    local_88 = param_1;
LAB_140010526:
    plVar12 = local_78;
    local_230 = param_1;
    if (local_78 != (longlong *)0x0) {
      if (param_1 == (longlong *)0x0) {
LAB_140010580:
        if (DAT_14011ca28 != 0) {
          iVar25 = (*DAT_14011ca60)(local_78);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar25;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(plVar12);
      }
      else if (param_1[0x60] == 0) {
        if ((longlong *)param_1[0x3e] <= local_78) goto LAB_140010580;
        if (local_78 < (longlong *)param_1[0x3c]) {
          if (local_78 < (longlong *)param_1[0x3d]) goto LAB_140010580;
          *local_78 = param_1[0x39];
          param_1[0x39] = (longlong)local_78;
        }
        else {
          *local_78 = param_1[0x3b];
          param_1[0x3b] = (longlong)local_78;
        }
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)local_78);
      }
    }
    puVar10 = local_70;
    local_78 = (longlong *)0x0;
    uVar23 = *(uint *)(param_1 + 5);
    if (0 < (int)uVar23) {
      lVar14 = param_1[4];
      if (uVar23 == 1) {
        uVar16 = 0;
      }
      else {
        plVar12 = (longlong *)(lVar14 + 0x28);
        uVar16 = 0;
        do {
          puVar15 = (undefined8 *)plVar12[-4];
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          puVar15 = (undefined8 *)*plVar12;
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          uVar16 = uVar16 + 2;
          plVar12 = plVar12 + 8;
        } while ((uVar23 & 0x7ffffffe) != uVar16);
        if ((uVar23 & 1) == 0) goto LAB_14001065e;
      }
      puVar15 = *(undefined8 **)(lVar14 + 8 + uVar16 * 0x20);
      if (puVar15 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar15[1] + 8) = *puVar15;
      }
    }
LAB_14001065e:
    pcVar18 = (char *)0x0;
    pcVar19 = (char *)local_98;
    pplVar21 = local_a0;
    pplVar11 = (longlong **)
               FUN_140011020((longlong *)&local_230,0,(byte *)local_98,(longlong)local_a0);
    if (pplVar11 == (longlong **)0x0) {
LAB_140010dc6:
      uVar23 = 1;
      if (local_228[0] != (longlong *)0x0) {
        local_78 = local_228[0];
        local_228[0] = (longlong *)0x0;
      }
      goto LAB_140010de3;
    }
    if (*(char *)((longlong)pplVar11 + 0x3f) == '\x01') {
      pcVar18 = "cannot open virtual table: %s";
LAB_140010db6:
      pcVar19 = (char *)local_98;
      FUN_1400117e0((longlong *)&local_230);
      goto LAB_140010dc6;
    }
    if (((ulonglong)pplVar11[6] & 0x80) != 0) {
      pcVar18 = "cannot open table without rowid: %s";
      goto LAB_140010db6;
    }
    if (*(char *)((longlong)pplVar11 + 0x3f) == '\x02') {
      pcVar18 = "cannot open view: %s";
      goto LAB_140010db6;
    }
    *(longlong ***)(puVar10 + 0xc) = pplVar11;
    pplVar21 = (longlong **)param_1[4];
    pcVar18 = (char *)pplVar11[0xc];
    if ((longlong **)pcVar18 == (longlong **)0x0) {
      lVar14 = -0x8000;
    }
    else {
      pcVar19 = (char *)(pplVar21 + 3);
      lVar14 = -0x100000000;
      do {
        lVar14 = lVar14 + 0x100000000;
        pplVar26 = *(longlong ***)pcVar19;
        pcVar19 = (char *)((longlong)pcVar19 + 0x20);
      } while (pplVar26 != (longlong **)pcVar18);
      lVar14 = lVar14 >> 0x20;
    }
    *(longlong **)(puVar10 + 10) = pplVar21[lVar14 * 4];
    uVar23 = (uint)*(short *)((longlong)pplVar11 + 0x36);
    local_68 = pplVar11;
    if (0 < (int)uVar23) {
      pcVar18 = (char *)(ulonglong)uVar23;
      pplVar26 = (longlong **)0x0;
LAB_140010717:
      pcVar19 = (char *)pplVar11[1][(longlong)pplVar26 * 3];
      pplVar21 = (longlong **)0x0;
      do {
        bVar1 = *(byte *)((longlong)pcVar19 + (longlong)pplVar21);
        if (bVar1 == *(byte *)((longlong)param_4 + (longlong)pplVar21)) {
          if ((ulonglong)bVar1 == 0) goto LAB_140010773;
        }
        else if ((&DAT_1400fd2b0)[bVar1] !=
                 (&DAT_1400fd2b0)[*(byte *)((longlong)param_4 + (longlong)pplVar21)])
        goto LAB_140010760;
        pplVar21 = (longlong **)((longlong)pplVar21 + 1);
      } while( true );
    }
    pplVar26 = (longlong **)0x0;
LAB_140010773:
    uVar9 = (uint)pplVar26;
    if (uVar9 == uVar23) {
LAB_140010d8b:
      pcVar18 = "no such column: \"%s\"";
      pcVar19 = (char *)param_4;
LAB_140010f94:
      local_78 = (longlong *)FUN_140011980();
      uVar23 = 1;
      puVar10 = local_70;
      if (local_70 == (uint *)0x0) goto LAB_140010e89;
      goto LAB_140010dec;
    }
    if (param_6 != 0) {
      if ((*(byte *)((longlong)param_1 + 0x31) & 0x40) == 0) {
        pcVar19 = (char *)0x0;
      }
      else {
        pcVar19 = (char *)0x0;
        for (plVar12 = pplVar11[9]; plVar12 != (longlong *)0x0; plVar12 = (longlong *)plVar12[1]) {
          uVar23 = *(uint *)(plVar12 + 5);
          pcVar18 = (char *)(longlong)(int)uVar23;
          if (0 < (longlong)pcVar18) {
            if (uVar23 < 4) {
              pplVar21 = (longlong **)0x0;
            }
            else {
              pcVar18 = (char *)(ulonglong)(uVar23 & 0x7ffffffc);
              puVar10 = (uint *)(plVar12 + 0xe);
              pplVar21 = (longlong **)0x0;
              do {
                if (puVar10[-0xc] == uVar9) {
                  pcVar19 = "foreign key";
                }
                if (puVar10[-8] == uVar9) {
                  pcVar19 = "foreign key";
                }
                if (puVar10[-4] == uVar9) {
                  pcVar19 = "foreign key";
                }
                if (*puVar10 == uVar9) {
                  pcVar19 = "foreign key";
                }
                pplVar21 = (longlong **)((longlong)pplVar21 + 4);
                puVar10 = puVar10 + 0x10;
              } while ((longlong **)pcVar18 != pplVar21);
              if ((uVar23 & 3) == 0) goto LAB_140010940;
            }
            pcVar18 = (char *)(plVar12 + (longlong)pplVar21 * 2 + 8);
            pplVar21 = (longlong **)0x0;
            do {
              if (*(uint *)((longlong)pcVar18 + (longlong)pplVar21) == uVar9) {
                pcVar19 = "foreign key";
              }
              pplVar21 = pplVar21 + 2;
            } while ((longlong **)(ulonglong)((uVar23 & 3) << 4) != pplVar21);
          }
LAB_140010940:
        }
      }
      for (plVar12 = pplVar11[2]; plVar12 != (longlong *)0x0; plVar12 = (longlong *)plVar12[5]) {
        uVar3 = *(ushort *)((longlong)plVar12 + 0x5e);
        pplVar21 = (longlong **)0x0;
        if (uVar3 != 0) {
          pcVar18 = (char *)plVar12[1];
          if (uVar3 < 4) {
            pplVar11 = (longlong **)0x0;
          }
          else {
            pplVar21 = (longlong **)(ulonglong)(uVar3 & 0xfffffffc);
            pplVar11 = (longlong **)0x0;
            do {
              uVar22 = (uint)*(short *)((longlong)pcVar18 + (longlong)pplVar11 * 2);
              uVar23 = (uint)*(short *)((longlong)pcVar18 + (longlong)pplVar11 * 2 + 2);
              uVar24 = (uint)*(short *)((longlong)pcVar18 + (longlong)pplVar11 * 2 + 4);
              if (uVar9 == uVar22 || uVar22 == 0xfffffffe) {
                pcVar19 = "indexed";
              }
              if (uVar9 == uVar23 || uVar23 == 0xfffffffe) {
                pcVar19 = "indexed";
              }
              uVar23 = (uint)*(short *)((longlong)pcVar18 + (longlong)pplVar11 * 2 + 6);
              if (uVar9 == uVar24 || uVar24 == 0xfffffffe) {
                pcVar19 = "indexed";
              }
              if (uVar9 == uVar23) {
                pcVar19 = "indexed";
              }
              if (uVar23 == 0xfffffffe) {
                pcVar19 = "indexed";
              }
              pplVar11 = (longlong **)((longlong)pplVar11 + 4);
            } while (pplVar21 != pplVar11);
            param_1 = local_88;
            if ((longlong **)(ulonglong)(uVar3 & 3) == (longlong **)0x0) goto LAB_1400107b0;
          }
          pcVar18 = (char *)((longlong)pcVar18 + (longlong)pplVar11 * 2);
          pplVar21 = (longlong **)0x0;
          do {
            uVar23 = (uint)*(short *)((longlong)pcVar18 + (longlong)pplVar21 * 2);
            if (uVar9 == uVar23) {
              pcVar19 = "indexed";
            }
            if (uVar23 == 0xfffffffe) {
              pcVar19 = "indexed";
            }
            pplVar21 = (longlong **)((longlong)pplVar21 + 1);
          } while ((longlong **)(ulonglong)(uVar3 & 3) != pplVar21);
        }
LAB_1400107b0:
      }
      if ((longlong **)pcVar19 != (longlong **)0x0) {
        pcVar18 = "cannot open %s column for writing";
        goto LAB_140010f94;
      }
    }
    plVar12 = FUN_1400119b0((longlong *)&local_230);
    *(longlong **)(local_70 + 6) = plVar12;
    if (plVar12 == (longlong *)0x0) {
LAB_140010cba:
      puVar10 = local_70;
      cVar2 = *(char *)((longlong)param_1 + 99);
      *(short *)(local_70 + 2) = (short)pplVar26;
      *(longlong **)(local_70 + 8) = param_1;
      if (cVar2 != '\0') goto LAB_140010f70;
      pcVar19 = (char *)&local_78;
      pcVar18 = (char *)param_5;
      local_7c = FUN_140012230(local_70,(double *)param_5,(undefined8 *)pcVar19,(longlong *)pplVar21
                              );
      if ((0x30 < local_8c) || (local_7c != 0x11)) goto LAB_140010f70;
      local_8c = local_8c + 1;
      FUN_1400d1de0((undefined1 (*) [16])&local_230,0,400);
      local_7c = 0x11;
      goto LAB_140010526;
    }
    plVar5 = local_68[0xc];
    if (plVar5 == (longlong *)0x0) {
      iVar25 = -0x8000;
    }
    else {
      puVar15 = (undefined8 *)(param_1[4] + 0x18);
      iVar25 = -1;
      do {
        iVar25 = iVar25 + 1;
        plVar6 = (longlong *)*puVar15;
        puVar15 = puVar15 + 4;
      } while (plVar6 != plVar5);
    }
    lVar14 = *plVar5;
    uVar4 = *(undefined4 *)((longlong)plVar5 + 4);
    iVar8 = (int)plVar12[0x13];
    if (iVar8 < *(int *)((longlong)plVar12 + 0x9c)) {
      lVar17 = (longlong)iVar8;
      *(int *)(plVar12 + 0x13) = iVar8 + 1;
      lVar7 = plVar12[0x12];
      pcVar18 = (char *)(lVar17 * 3);
      *(undefined4 *)(lVar7 + lVar17 * 0x18) = 2;
      *(int *)(lVar7 + 4 + lVar17 * 0x18) = iVar25;
      pplVar21 = (longlong **)(ulonglong)local_5c;
      *(uint *)(lVar7 + 8 + lVar17 * 0x18) = local_5c;
      *(int *)(lVar7 + 0xc + lVar17 * 0x18) = (int)lVar14;
      *(undefined8 *)(lVar7 + 0x10 + lVar17 * 0x18) = 0;
    }
    else {
      pcVar18 = (char *)0x2;
      pplVar21 = (longlong **)(ulonglong)local_5c;
      iVar8 = FUN_1400535b0((longlong)plVar12,2,iVar25,local_5c,(int)lVar14);
    }
    if (*(char *)(*plVar12 + 99) == '\0') {
      lVar14 = plVar12[0x12];
      *(undefined1 *)(lVar14 + 1 + (longlong)iVar8 * 0x18) = 0xfd;
      *(undefined4 *)(lVar14 + 0x10 + (longlong)iVar8 * 0x18) = uVar4;
    }
    iVar8 = (int)plVar12[0x13];
    lVar14 = (longlong)iVar8;
    if (0 < lVar14) {
      pcVar18 = (char *)(lVar14 * 3);
      *(undefined2 *)(plVar12[0x12] + -0x16 + lVar14 * 0x18) = 1;
    }
    if (*(int *)((longlong)plVar12 + 0x9c) < iVar8 + 6) {
      uVar13 = FUN_140053640((longlong)plVar12);
      if ((int)uVar13 == 0) {
        iVar8 = (int)plVar12[0x13];
        goto LAB_140010ae9;
      }
      lVar14 = 0;
    }
    else {
LAB_140010ae9:
      lVar7 = plVar12[0x12];
      lVar17 = (longlong)iVar8;
      lVar14 = lVar7 + lVar17 * 0x18;
      *(undefined1 *)(lVar7 + lVar17 * 0x18) = 0xa7;
      puVar15 = (undefined8 *)(lVar7 + 1 + lVar17 * 0x18);
      *puVar15 = 0;
      puVar15[1] = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar17 * 0x18) = 0;
      *(undefined1 *)(lVar7 + 0x18 + lVar17 * 0x18) = 100;
      puVar15 = (undefined8 *)(lVar7 + 0x19 + lVar17 * 0x18);
      *puVar15 = 0;
      puVar15[1] = 0;
      *(undefined8 *)(lVar7 + 0x28 + lVar17 * 0x18) = 0;
      *(undefined1 *)(lVar7 + 0x30 + lVar17 * 0x18) = 0x21;
      *(undefined4 *)(lVar7 + 0x34 + lVar17 * 0x18) = 0;
      *(int *)(lVar7 + 0x38 + lVar17 * 0x18) = (int)plVar12[0x13] + 5;
      *(undefined4 *)(lVar7 + 0x3c + lVar17 * 0x18) = 1;
      *(undefined1 *)(lVar7 + 0x31 + lVar17 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x40 + lVar17 * 0x18) = 0;
      *(undefined2 *)(lVar7 + 0x32 + lVar17 * 0x18) = 0;
      *(undefined1 *)(lVar7 + 0x48 + lVar17 * 0x18) = 0x5c;
      *(undefined8 *)(lVar7 + 0x4c + lVar17 * 0x18) = 0;
      *(undefined4 *)(lVar7 + 0x54 + lVar17 * 0x18) = 1;
      *(undefined1 *)(lVar7 + 0x49 + lVar17 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x58 + lVar17 * 0x18) = 0;
      *(undefined2 *)(lVar7 + 0x4a + lVar17 * 0x18) = 0;
      pcVar18 = (char *)0x100000052;
      *(undefined8 *)(lVar7 + 0x60 + lVar17 * 0x18) = 0x100000052;
      puVar15 = (undefined8 *)(lVar7 + 0x68 + lVar17 * 0x18);
      *puVar15 = 0;
      puVar15[1] = 0;
      *(undefined1 *)(lVar7 + 0x78 + lVar17 * 0x18) = 0x45;
      puVar15 = (undefined8 *)(lVar7 + 0x79 + lVar17 * 0x18);
      *puVar15 = 0;
      puVar15[1] = 0;
      *(undefined8 *)(lVar7 + 0x88 + lVar17 * 0x18) = 0;
      *(int *)(plVar12 + 0x13) = (int)plVar12[0x13] + 6;
    }
    uVar23 = 1 << ((byte)iVar25 & 0x1f);
    *(uint *)((longlong)plVar12 + 0xd4) = *(uint *)((longlong)plVar12 + 0xd4) | uVar23;
    if ((iVar25 != 1) &&
       (pcVar18 = (char *)((longlong)iVar25 * 0x20),
       *(char *)(*(longlong *)(*(longlong *)(*plVar12 + 0x20) + 8 + (longlong)pcVar18) + 0x11) !=
       '\0')) {
      *(uint *)(plVar12 + 0x1b) = *(uint *)(plVar12 + 0x1b) | uVar23;
    }
    if (*(char *)((longlong)local_88 + 99) == '\0') {
      *(int *)(lVar14 + 4) = iVar25;
      *(undefined4 *)(lVar14 + 8) = *(undefined4 *)(local_68 + 5);
      *(uint *)(lVar14 + 0xc) = local_5c;
      if (*(char *)(*plVar12 + 99) == '\0') {
        pcVar18 = (char *)(plVar12[0x12] + 0x30);
        pplVar21 = (longlong **)0x0;
        FUN_1400537b0(plVar12,(longlong)pcVar18,*local_68,0);
        if (*(char *)((longlong)local_88 + 99) != '\0') goto LAB_140010f56;
      }
      if (param_6 != 0) {
        *(undefined1 *)(lVar14 + 0x18) = 0x65;
      }
      *(undefined4 *)(lVar14 + 0x20) = *(undefined4 *)(local_68 + 5);
      *(int *)(lVar14 + 0x24) = iVar25;
      *(undefined1 *)(lVar14 + 0x19) = 0xfd;
      *(int *)(lVar14 + 0x28) = *(short *)((longlong)local_68 + 0x36) + 1;
      *(int *)(lVar14 + 0x50) = (int)*(short *)((longlong)local_68 + 0x36);
      local_128 = 0;
      local_1fc = 0x100000001;
      pcVar18 = (char *)&local_230;
      pcVar19 = (char *)local_68;
      FUN_140011d30(plVar12,(longlong)pcVar18);
      param_1 = local_88;
      goto LAB_140010cba;
    }
LAB_140010f56:
    *(short *)(local_70 + 2) = (short)pplVar26;
    *(longlong **)(local_70 + 8) = local_88;
    pcVar19 = (char *)local_68;
    param_1 = local_88;
    puVar10 = local_70;
LAB_140010f70:
    uVar23 = local_7c;
    if (local_7c == 0) goto LAB_140010d78;
LAB_140010dec:
    plVar12 = *(longlong **)(puVar10 + 6);
    if (plVar12 != (longlong *)0x0) {
      if ((*(int *)((longlong)plVar12 + 0x24) == 0x319c2973) ||
         (*(int *)((longlong)plVar12 + 0x24) == 0x2df20da3)) {
        FUN_14000ce70(plVar12,pcVar18,(longlong)pcVar19,(longlong *)pplVar21);
      }
      FUN_1400302c0(plVar12);
    }
    puVar10 = local_70;
    if (param_1 == (longlong *)0x0) {
LAB_140010e5d:
      if (DAT_14011ca28 != 0) {
        iVar25 = (*DAT_14011ca60)(local_70);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar25;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar10);
    }
    else if (param_1[0x60] == 0) {
      if ((uint *)param_1[0x3e] <= local_70) goto LAB_140010e5d;
      if (local_70 < (uint *)param_1[0x3c]) {
        if (local_70 < (uint *)param_1[0x3d]) goto LAB_140010e5d;
        *(longlong *)local_70 = param_1[0x39];
        param_1[0x39] = (longlong)local_70;
      }
      else {
        *(longlong *)local_70 = param_1[0x3b];
        param_1[0x3b] = (longlong)local_70;
      }
    }
    else {
      FUN_14001cf80((longlong)param_1,(ulonglong)local_70);
    }
  }
LAB_140010e89:
  plVar12 = local_78;
  puVar20 = &DAT_1400fd3c2;
  if (local_78 == (longlong *)0x0) {
    puVar20 = (undefined *)0x0;
  }
  FUN_14000a390(param_1,uVar23,(longlong)puVar20);
  if (plVar12 == (longlong *)0x0) goto LAB_140010f1b;
  if (param_1 != (longlong *)0x0) {
    if (param_1[0x60] != 0) {
      FUN_14001cf80((longlong)param_1,(ulonglong)plVar12);
      goto LAB_140010f1b;
    }
    if (plVar12 < (longlong *)param_1[0x3e]) {
      if ((longlong *)param_1[0x3c] <= plVar12) {
        *plVar12 = param_1[0x3b];
        param_1[0x3b] = (longlong)plVar12;
        goto LAB_140010f1b;
      }
      if ((longlong *)param_1[0x3d] <= plVar12) {
        *plVar12 = param_1[0x39];
        param_1[0x39] = (longlong)plVar12;
        goto LAB_140010f1b;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar25 = (*DAT_14011ca60)(plVar12);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar25;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar12);
LAB_140010f1b:
  FUN_1400123c0((longlong *)&local_230);
  if ((uVar23 != 0) || (uVar9 = 0, *(char *)((longlong)param_1 + 99) != '\0')) {
    uVar9 = FUN_1400303b0(param_1,uVar23);
  }
  return uVar9;
LAB_140010760:
  pplVar26 = (longlong **)((longlong)pplVar26 + 1);
  if (pplVar26 == (longlong **)pcVar18) goto LAB_140010d8b;
  goto LAB_140010717;
}

