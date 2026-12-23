
void FUN_1400b10f0(undefined **param_1,longlong *param_2,longlong *param_3,int param_4,int param_5,
                  undefined4 param_6,short param_7,byte param_8,byte param_9,char param_10,
                  int param_11)

{
  char cVar1;
  byte bVar2;
  int iVar3;
  longlong *plVar4;
  byte *pbVar5;
  bool bVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  undefined **ppuVar12;
  undefined1 (*pauVar13) [16];
  longlong lVar14;
  uint *puVar15;
  longlong lVar16;
  ulonglong uVar17;
  longlong lVar18;
  short sVar19;
  ulonglong uVar20;
  ushort *puVar21;
  byte *pbVar22;
  uint uVar23;
  ulonglong uVar24;
  longlong *plVar25;
  uint *puVar26;
  int iVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  short sVar31;
  short sVar32;
  short sVar33;
  short sVar34;
  short sVar35;
  short sVar36;
  short sVar37;
  short sVar38;
  short sVar39;
  short sVar40;
  short sVar41;
  short sVar42;
  char local_a8;
  int local_a0;
  uint local_90;
  
  local_a0 = param_11;
  plVar4 = (longlong *)param_1[2];
  iVar27 = *(int *)((longlong)param_1 + 0x44);
  iVar7 = iVar27 + -1;
  *(int *)((longlong)param_1 + 0x44) = iVar7;
  local_a8 = ((*(byte *)(param_2 + 6) & 0x80) == 0) * '\x03' + '\x1e';
  if (param_10 == '\0') {
    iVar10 = (int)plVar4[0x13];
    if (iVar10 < *(int *)((longlong)plVar4 + 0x9c)) {
      lVar16 = (longlong)iVar10;
      *(int *)(plVar4 + 0x13) = iVar10 + 1;
      lVar14 = plVar4[0x12];
      *(char *)(lVar14 + lVar16 * 0x18) = local_a8;
      *(undefined2 *)(lVar14 + 2 + lVar16 * 0x18) = 0;
      *(int *)(lVar14 + 4 + lVar16 * 0x18) = param_4;
      *(int *)(lVar14 + 8 + lVar16 * 0x18) = iVar7;
      *(undefined4 *)(lVar14 + 0xc + lVar16 * 0x18) = param_6;
      *(undefined8 *)(lVar14 + 0x10 + lVar16 * 0x18) = 0;
      *(undefined1 *)(lVar14 + 1 + lVar16 * 0x18) = 0;
    }
    else {
      iVar10 = FUN_1400535b0((longlong)plVar4,local_a8,param_4,iVar7,param_6);
    }
    if (*(char *)(*plVar4 + 99) == '\0') {
      lVar14 = plVar4[0x12];
      *(undefined1 *)(lVar14 + 1 + (longlong)iVar10 * 0x18) = 0xfd;
      *(int *)(lVar14 + 0x10 + (longlong)iVar10 * 0x18) = (int)param_7;
    }
  }
  uVar11 = (uint)param_9;
  if ((((*param_1)[0x31] & 0x40) != 0) && (*(char *)((longlong)param_2 + 0x3f) == '\0')) {
    pbVar5 = (byte *)*param_2;
    lVar14 = param_2[0xc];
    puVar26 = (uint *)(lVar14 + 0x50);
    if (*(longlong *)(lVar14 + 0x60) == 0) {
      puVar15 = (uint *)(lVar14 + 0x54);
    }
    else {
      bVar2 = *pbVar5;
      if (bVar2 == 0) {
        uVar9 = 0;
      }
      else {
        uVar9 = 0;
        pbVar22 = pbVar5;
        do {
          pbVar22 = pbVar22 + 1;
          uVar9 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar9) * -0x61c8864f;
          bVar2 = *pbVar22;
        } while (bVar2 != 0);
      }
      puVar26 = (uint *)(*(longlong *)(lVar14 + 0x60) +
                        ((ulonglong)uVar9 % (ulonglong)*puVar26) * 0x10);
      puVar15 = puVar26;
    }
    uVar9 = *puVar15;
    puVar15 = (uint *)&DAT_14011eb38;
    if (uVar9 != 0) {
      puVar15 = puVar26 + 2;
LAB_1400b18b3:
      puVar15 = *(uint **)puVar15;
      uVar9 = uVar9 - 1;
      lVar14 = 0;
      do {
        bVar2 = *(byte *)(*(longlong *)(puVar15 + 6) + lVar14);
        if (bVar2 == pbVar5[lVar14]) {
          if ((ulonglong)bVar2 == 0) break;
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar5[lVar14]]) goto LAB_1400b18f5;
        lVar14 = lVar14 + 1;
      } while( true );
    }
    goto LAB_1400b1911;
  }
  if (param_3 == (longlong *)0x0) goto LAB_1400b1941;
LAB_1400b1264:
  plVar25 = param_3;
  uVar8 = 0;
  do {
    if (((char)plVar25[2] == '\x7f') && ((*(byte *)((longlong)plVar25 + 0x11) & 3) != 0)) {
      uVar9 = 0xffffffff;
      if (*(char *)((longlong)plVar25 + 0x12) == '\0') {
        ppuVar12 = (undefined **)param_1[0x14];
        if ((undefined **)param_1[0x14] == (undefined **)0x0) {
          ppuVar12 = param_1;
        }
        for (pauVar13 = (undefined1 (*) [16])ppuVar12[0x2e]; pauVar13 != (undefined1 (*) [16])0x0;
            pauVar13 = *(undefined1 (**) [16])(*pauVar13 + 8)) {
          if ((*(longlong **)*pauVar13 == plVar25) && (*(uint *)(pauVar13[1] + 8) == uVar11))
          goto LAB_1400b126c;
        }
        pauVar13 = FUN_1400b3730((longlong *)param_1,plVar25,(undefined *)param_2,
                                 (ulonglong *)(ulonglong)uVar11);
        if (pauVar13 != (undefined1 (*) [16])0x0) {
LAB_1400b126c:
          uVar8 = uVar8 | *(uint *)(pauVar13[1] + 0xc);
        }
        goto LAB_1400b1270;
      }
    }
    else {
LAB_1400b1270:
      uVar9 = uVar8;
    }
    plVar25 = (longlong *)plVar25[8];
    uVar8 = uVar9;
  } while (plVar25 != (longlong *)0x0);
  bVar6 = false;
LAB_1400b12f3:
  uVar8 = FUN_1400b1f20((longlong *)param_1,param_2);
  iVar10 = *(int *)(param_1 + 7);
  local_90 = iVar10 + 1;
  *(int *)(param_1 + 7) = iVar10 + 1 + (int)*(short *)((longlong)param_2 + 0x36);
  iVar3 = (int)plVar4[0x13];
  lVar14 = (longlong)iVar3;
  if (iVar3 < *(int *)((longlong)plVar4 + 0x9c)) {
    *(int *)(plVar4 + 0x13) = iVar3 + 1;
    lVar16 = plVar4[0x12];
    *(undefined4 *)(lVar16 + lVar14 * 0x18) = 0x4e;
    *(undefined4 *)(lVar16 + 4 + lVar14 * 0x18) = param_6;
    *(uint *)(lVar16 + 8 + lVar14 * 0x18) = local_90;
    *(undefined4 *)(lVar16 + 0xc + lVar14 * 0x18) = 0;
    *(undefined8 *)(lVar16 + 0x10 + lVar14 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar4,0x4e,param_6,local_90,0);
  }
  sVar19 = *(short *)((longlong)param_2 + 0x36);
  if (0 < sVar19) {
    lVar14 = 0;
    uVar24 = 0;
    do {
      uVar23 = (uint)uVar24;
      if (((uVar8 | uVar9) == 0xffffffff) ||
         ((uVar24 < 0x20 && (((uVar8 | uVar9) >> (uVar23 & 0x1f) & 1) != 0)))) {
        sVar19 = (short)uVar24;
        if ((*(byte *)(param_2 + 6) & 0x20) != 0) {
          lVar16 = param_2[1];
          if (uVar23 == 0) {
            sVar19 = 0;
          }
          else {
            if (uVar24 < 4) {
              uVar17 = 0;
              sVar19 = 0;
            }
            else {
              if (uVar24 < 0x10) {
                sVar19 = 0;
                uVar20 = 0;
              }
              else {
                uVar20 = uVar24 & 0xfffffffffffffff0;
                uVar17 = uVar24 & 0x7ffffffffffffff0;
                puVar21 = (ushort *)(lVar16 + 0x17a);
                sVar19 = 0;
                sVar28 = 0;
                sVar29 = 0;
                sVar30 = 0;
                sVar31 = 0;
                sVar32 = 0;
                sVar33 = 0;
                sVar34 = 0;
                sVar35 = 0;
                sVar36 = 0;
                sVar37 = 0;
                sVar38 = 0;
                sVar39 = 0;
                sVar40 = 0;
                sVar41 = 0;
                sVar42 = 0;
                do {
                  sVar35 = sVar35 + ((puVar21[-0xb4] ^ 0xffff) >> 5 & 1);
                  sVar36 = sVar36 + ((puVar21[-0xa8] ^ 0xffff) >> 5 & 1);
                  sVar37 = sVar37 + ((puVar21[-0x9c] ^ 0xffff) >> 5 & 1);
                  sVar38 = sVar38 + ((puVar21[-0x90] ^ 0xffff) >> 5 & 1);
                  sVar39 = sVar39 + ((puVar21[-0x84] ^ 0xffff) >> 5 & 1);
                  sVar40 = sVar40 + ((puVar21[-0x78] ^ 0xffff) >> 5 & 1);
                  sVar41 = sVar41 + ((puVar21[-0x6c] ^ 0xffff) >> 5 & 1);
                  sVar42 = sVar42 + ((puVar21[-0x60] ^ 0xffff) >> 5 & 1);
                  sVar19 = sVar19 + ((puVar21[-0x54] ^ 0xffff) >> 5 & 1);
                  sVar28 = sVar28 + ((puVar21[-0x48] ^ 0xffff) >> 5 & 1);
                  sVar29 = sVar29 + ((puVar21[-0x3c] ^ 0xffff) >> 5 & 1);
                  sVar30 = sVar30 + ((puVar21[-0x30] ^ 0xffff) >> 5 & 1);
                  sVar31 = sVar31 + ((puVar21[-0x24] ^ 0xffff) >> 5 & 1);
                  sVar32 = sVar32 + ((puVar21[-0x18] ^ 0xffff) >> 5 & 1);
                  sVar33 = sVar33 + ((puVar21[-0xc] ^ 0xffff) >> 5 & 1);
                  sVar34 = sVar34 + ((*puVar21 ^ 0xffff) >> 5 & 1);
                  puVar21 = puVar21 + 0xc0;
                  uVar20 = uVar20 - 0x10;
                } while (uVar20 != 0);
                sVar19 = sVar34 + sVar42 + sVar30 + sVar38 + sVar32 + sVar40 + sVar28 + sVar36 +
                         sVar33 + sVar41 + sVar29 + sVar37 + sVar31 + sVar39 + sVar19 + sVar35;
                if (uVar24 == uVar17) goto LAB_1400b167e;
                uVar20 = uVar17;
                if ((uVar24 & 0xc) == 0) goto LAB_1400b1655;
              }
              uVar17 = uVar24 & 0x7ffffffffffffffc;
              sVar28 = 0;
              sVar29 = 0;
              sVar30 = 0;
              puVar21 = (ushort *)(lVar16 + uVar20 * 0x18 + 0x5a);
              lVar18 = uVar20 - (uVar24 & 0xfffffffffffffffc);
              do {
                sVar19 = sVar19 + ((puVar21[-0x24] ^ 0xffff) >> 5 & 1);
                sVar28 = sVar28 + ((puVar21[-0x18] ^ 0xffff) >> 5 & 1);
                sVar29 = sVar29 + ((puVar21[-0xc] ^ 0xffff) >> 5 & 1);
                sVar30 = sVar30 + ((*puVar21 ^ 0xffff) >> 5 & 1);
                puVar21 = puVar21 + 0x30;
                lVar18 = lVar18 + 4;
              } while (lVar18 != 0);
              sVar19 = sVar30 + sVar28 + sVar29 + sVar19;
              if (uVar24 == uVar17) goto LAB_1400b167e;
            }
LAB_1400b1655:
            lVar18 = uVar17 * 0x18;
            do {
              sVar19 = sVar19 + (ushort)((*(byte *)(lVar16 + 0x12 + lVar18) & 0x20) == 0);
              lVar18 = lVar18 + 0x18;
            } while (lVar14 + lVar18 != 0);
          }
LAB_1400b167e:
          if ((*(byte *)(lVar16 + 0x12 + ((longlong)(uVar24 << 0x10) >> 0x10) * 0x18) & 0x20) != 0)
          {
            sVar19 = ((short)uVar24 - sVar19) + (short)param_2[7];
          }
        }
        FUN_14007ac70(plVar4,(longlong)param_2,param_4,uVar23,(int)sVar19 + iVar10 + 2);
        sVar19 = *(short *)((longlong)param_2 + 0x36);
      }
      uVar24 = uVar24 + 1;
      lVar14 = lVar14 + -0x18;
    } while ((longlong)uVar24 < (longlong)sVar19);
  }
  if (!bVar6) {
    lVar14 = plVar4[0x13];
    plVar25 = param_3;
    do {
      if (((char)plVar25[2] == '\x7f') && (*(char *)((longlong)plVar25 + 0x11) == '\x01')) {
        if (*(char *)((longlong)plVar25 + 0x12) == '\0') {
          FUN_1400b4850((longlong *)param_1,plVar25,param_2,local_90,uVar11,iVar7);
        }
        else if (param_1[0x14] == (undefined *)0x0) {
          FUN_1400b4960((longlong *)param_1,(longlong)plVar25,(longlong)param_2,local_90);
        }
      }
      plVar25 = (longlong *)plVar25[8];
    } while (plVar25 != (longlong *)0x0);
    iVar10 = (int)plVar4[0x13];
    if ((int)lVar14 < iVar10) {
      if (iVar10 < *(int *)((longlong)plVar4 + 0x9c)) {
        lVar16 = (longlong)iVar10;
        *(int *)(plVar4 + 0x13) = iVar10 + 1;
        lVar14 = plVar4[0x12];
        *(char *)(lVar14 + lVar16 * 0x18) = local_a8;
        *(undefined2 *)(lVar14 + 2 + lVar16 * 0x18) = 0;
        *(int *)(lVar14 + 4 + lVar16 * 0x18) = param_4;
        *(int *)(lVar14 + 8 + lVar16 * 0x18) = iVar7;
        *(undefined4 *)(lVar14 + 0xc + lVar16 * 0x18) = param_6;
        *(undefined8 *)(lVar14 + 0x10 + lVar16 * 0x18) = 0;
        *(undefined1 *)(lVar14 + 1 + lVar16 * 0x18) = 0;
      }
      else {
        iVar10 = FUN_1400535b0((longlong)plVar4,local_a8,param_4,iVar7,param_6);
      }
      local_a0 = -1;
      if (*(char *)(*plVar4 + 99) == '\0') {
        lVar14 = plVar4[0x12];
        *(undefined1 *)(lVar14 + 1 + (longlong)iVar10 * 0x18) = 0xfd;
        *(int *)(lVar14 + 0x10 + (longlong)iVar10 * 0x18) = (int)param_7;
      }
    }
  }
  FUN_1400b24c0(param_1,param_2,(ulonglong)local_90,0,0,0);
  cVar1 = *(char *)((longlong)param_2 + 0x3f);
  param_11 = local_a0;
joined_r0x0001400b194c:
  if (cVar1 == '\x02') goto LAB_1400b1b0f;
  FUN_1400b3210((ulonglong *)param_1,(longlong)param_2,param_4,param_5,(int *)0x0,param_11);
  iVar10 = (int)plVar4[0x13];
  lVar14 = (longlong)iVar10;
  if (iVar10 < *(int *)((longlong)plVar4 + 0x9c)) {
    *(int *)(plVar4 + 0x13) = iVar10 + 1;
    lVar16 = plVar4[0x12];
    *(undefined4 *)(lVar16 + lVar14 * 0x18) = 0x80;
    *(int *)(lVar16 + 4 + lVar14 * 0x18) = param_4;
    *(uint *)(lVar16 + 8 + lVar14 * 0x18) = (uint)param_8;
    *(undefined4 *)(lVar16 + 0xc + lVar14 * 0x18) = 0;
    *(undefined8 *)(lVar16 + 0x10 + lVar14 * 0x18) = 0;
    if (*(char *)((longlong)param_1 + 0x1e) != '\0') goto LAB_1400b19e7;
LAB_1400b1a33:
    if (*(char *)(*plVar4 + 99) == '\0') {
      lVar14 = plVar4[0x12];
      lVar16 = plVar4[0x13];
      *(undefined1 *)(lVar14 + -0x17 + (longlong)(int)lVar16 * 0x18) = 0xfa;
      *(longlong **)(lVar14 + -8 + (longlong)(int)lVar16 * 0x18) = param_2;
    }
  }
  else {
    FUN_1400535b0((longlong)plVar4,0x80,param_4,(uint)param_8,0);
    if (*(char *)((longlong)param_1 + 0x1e) == '\0') goto LAB_1400b1a33;
LAB_1400b19e7:
    if (*param_2 != 0) {
      lVar14 = 0;
      do {
        bVar2 = *(byte *)(*param_2 + lVar14);
        if (bVar2 == "sqlite_stat1"[lVar14]) {
          if ((ulonglong)bVar2 == 0) goto LAB_1400b1a33;
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)"sqlite_stat1"[lVar14]]) break;
        lVar14 = lVar14 + 1;
      } while( true );
    }
  }
  if ((param_10 != '\0') && (0 < (longlong)(int)plVar4[0x13])) {
    *(undefined2 *)(plVar4[0x12] + -0x16 + (longlong)(int)plVar4[0x13] * 0x18) = 4;
  }
  if (param_11 != param_4 && -1 < param_11) {
    iVar10 = (int)plVar4[0x13];
    lVar14 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar10 + 1;
      lVar16 = plVar4[0x12];
      *(undefined4 *)(lVar16 + lVar14 * 0x18) = 0x80;
      *(int *)(lVar16 + 4 + lVar14 * 0x18) = param_11;
      *(undefined1 (*) [16])(lVar16 + 8 + lVar14 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      FUN_1400535b0((longlong)plVar4,0x80,param_11,0,0);
    }
  }
  if (0 < (longlong)(int)plVar4[0x13]) {
    *(ushort *)(plVar4[0x12] + -0x16 + (longlong)(int)plVar4[0x13] * 0x18) =
         (ushort)(param_10 == '\x02') * 2;
  }
LAB_1400b1b0f:
  if (((*param_1)[0x31] & 0x40) != 0) {
    pbVar5 = (byte *)*param_2;
    lVar14 = param_2[0xc];
    puVar26 = (uint *)(lVar14 + 0x50);
    if (*(longlong *)(lVar14 + 0x60) == 0) {
      puVar15 = (uint *)(lVar14 + 0x54);
    }
    else {
      bVar2 = *pbVar5;
      if (bVar2 == 0) {
        uVar11 = 0;
      }
      else {
        uVar11 = 0;
        pbVar22 = pbVar5;
        do {
          pbVar22 = pbVar22 + 1;
          uVar11 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar11) * -0x61c8864f;
          bVar2 = *pbVar22;
        } while (bVar2 != 0);
      }
      puVar26 = (uint *)(*(longlong *)(lVar14 + 0x60) +
                        ((ulonglong)uVar11 % (ulonglong)*puVar26) * 0x10);
      puVar15 = puVar26;
    }
    uVar11 = *puVar15;
    puVar15 = (uint *)&DAT_14011eb38;
    if (uVar11 != 0) {
      puVar26 = puVar26 + 2;
LAB_1400b1c95:
      puVar26 = *(uint **)puVar26;
      uVar11 = uVar11 - 1;
      lVar14 = 0;
      do {
        bVar2 = *(byte *)(*(longlong *)(puVar26 + 6) + lVar14);
        if (bVar2 == pbVar5[lVar14]) {
          if ((ulonglong)bVar2 == 0) {
            puVar15 = puVar26;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar5[lVar14]]) goto LAB_1400b1ce0;
        lVar14 = lVar14 + 1;
      } while( true );
    }
LAB_1400b1cef:
    for (plVar25 = *(longlong **)(puVar15 + 4); plVar25 != (longlong *)0x0;
        plVar25 = (longlong *)plVar25[3]) {
      pauVar13 = FUN_1400b75d0((longlong *)param_1,(longlong)param_2,plVar25,0);
      if (pauVar13 != (undefined1 (*) [16])0x0) {
        FUN_1400b4850((longlong *)param_1,(longlong *)pauVar13,param_2,local_90,2,0);
      }
    }
  }
  for (; param_3 != (longlong *)0x0; param_3 = (longlong *)param_3[8]) {
    if (((char)param_3[2] == '\x7f') && (*(char *)((longlong)param_3 + 0x11) == '\x02')) {
      if (*(char *)((longlong)param_3 + 0x12) == '\0') {
        FUN_1400b4850((longlong *)param_1,param_3,param_2,local_90,(uint)param_9,iVar7);
      }
      else if (param_1[0x14] == (undefined *)0x0) {
        FUN_1400b4960((longlong *)param_1,(longlong)param_3,(longlong)param_2,local_90);
      }
    }
  }
  plVar25 = (longlong *)plVar4[3];
  iVar27 = -iVar27;
  if (*(int *)((longlong)plVar25 + 0x44) + (int)plVar25[9] < 0) {
    FUN_14007fcb0(plVar25,(longlong)plVar4,iVar27);
    return;
  }
  *(int *)(plVar25[10] + (longlong)iVar27 * 4) = (int)plVar4[0x13];
  return;
LAB_1400b18f5:
  if (uVar9 == 0) goto code_r0x0001400b18fb;
  goto LAB_1400b18b3;
code_r0x0001400b18fb:
  puVar15 = (uint *)&DAT_14011eb38;
LAB_1400b1911:
  if ((*(longlong *)(puVar15 + 4) != 0) || (param_2[9] != 0 || param_3 != (longlong *)0x0)) {
    if (param_3 != (longlong *)0x0) goto LAB_1400b1264;
    uVar9 = 0;
    bVar6 = true;
    goto LAB_1400b12f3;
  }
LAB_1400b1941:
  local_90 = 0;
  cVar1 = *(char *)((longlong)param_2 + 0x3f);
  goto joined_r0x0001400b194c;
LAB_1400b1ce0:
  if (uVar11 == 0) goto LAB_1400b1cef;
  goto LAB_1400b1c95;
}

