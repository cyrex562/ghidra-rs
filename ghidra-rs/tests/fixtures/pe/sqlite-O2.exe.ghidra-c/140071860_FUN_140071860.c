
void FUN_140071860(ulonglong *param_1,int *param_2,undefined8 *param_3)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined8 *puVar4;
  byte bVar5;
  char cVar6;
  int iVar7;
  uint uVar8;
  longlong *plVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  byte *pbVar12;
  longlong *plVar13;
  int iVar14;
  char *pcVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined1 *puVar18;
  byte *pbVar19;
  short sVar20;
  int iVar21;
  longlong lVar22;
  ulonglong uVar23;
  byte bVar24;
  int iVar25;
  int iVar26;
  char *pcVar27;
  uint uVar28;
  ulonglong uVar29;
  uint uVar30;
  
  uVar2 = *param_1;
  if (*(char *)(uVar2 + 99) != '\0') goto LAB_14007187e;
  if (*(longlong *)(param_2 + 2) == 0) {
    plVar9 = (longlong *)(param_2 + 4);
  }
  else {
    plVar9 = (longlong *)(*(longlong *)(uVar2 + 0x20) + 0x18);
    lVar22 = -0x100000000;
    do {
      lVar22 = lVar22 + 0x100000000;
      lVar3 = *plVar9;
      plVar9 = plVar9 + 4;
    } while (lVar3 != *(longlong *)(param_2 + 2));
    plVar9 = (longlong *)(*(longlong *)(uVar2 + 0x20) + (lVar22 >> 0x1b));
  }
  puVar10 = (undefined8 *)FUN_140011020((longlong *)param_1,0,*(byte **)(param_2 + 6),*plVar9);
  if ((puVar10 == (undefined8 *)0x0) ||
     (uVar11 = FUN_1400c4710((longlong *)param_1,puVar10), (int)uVar11 != 0)) goto LAB_14007187e;
  pcVar15 = (char *)0x0;
  if (*(char *)((longlong)puVar10 + 0x3f) == '\x02') {
    pcVar15 = "view";
  }
  pcVar27 = "virtual table";
  if (*(char *)((longlong)puVar10 + 0x3f) != '\x01') {
    pcVar27 = pcVar15;
  }
  if (pcVar27 != (char *)0x0) {
    FUN_1400117e0((longlong *)param_1);
    goto LAB_14007187e;
  }
  if ((param_3 == (undefined8 *)0x0) ||
     (puVar4 = (undefined8 *)*param_3, puVar4 == (undefined8 *)0x0)) goto LAB_14007187e;
  uVar16 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar12 = (byte *)FUN_14001cfd0(uVar2,uVar16 + 1);
  if (pbVar12 == (byte *)0x0) goto LAB_14007187e;
  FUN_1400d2d90((undefined8 *)pbVar12,puVar4,uVar16);
  pbVar12[uVar16] = 0;
  bVar24 = *pbVar12;
  uVar16 = (ulonglong)bVar24;
  if ((char)(&DAT_1400fd560)[uVar16] < '\0') {
    bVar5 = 0x5d;
    if (bVar24 != 0x5b) {
      bVar5 = bVar24;
    }
    iVar21 = 1;
    uVar16 = 0;
    do {
      bVar24 = pbVar12[iVar21];
      if (pbVar12[iVar21] == bVar5) {
        if (pbVar12[(longlong)iVar21 + 1] != bVar5) goto LAB_140071a08;
        iVar21 = iVar21 + 1;
        bVar24 = bVar5;
      }
      pbVar12[uVar16] = bVar24;
      uVar16 = uVar16 + 1;
      iVar21 = iVar21 + 1;
    } while( true );
  }
  goto LAB_140071a11;
LAB_140071a82:
  lVar22 = lVar22 + 1;
  goto LAB_140071a86;
LAB_140071a08:
  pbVar12[uVar16 & 0xffffffff] = 0;
  uVar16 = (ulonglong)*pbVar12;
LAB_140071a11:
  if ((char)uVar16 == '\0') {
    cVar6 = '\0';
  }
  else {
    cVar6 = '\0';
    pbVar19 = pbVar12;
    do {
      pbVar19 = pbVar19 + 1;
      cVar6 = cVar6 + (&DAT_1400fd2b0)[uVar16];
      uVar16 = (ulonglong)*pbVar19;
    } while (*pbVar19 != 0);
  }
  sVar20 = *(short *)((longlong)puVar10 + 0x36);
  if (0 < sVar20) {
    uVar30 = 0;
    plVar9 = (longlong *)puVar10[1];
    do {
      if (*(char *)((longlong)plVar9 + 0xe) == cVar6) {
        lVar22 = 0;
LAB_140071a86:
        bVar24 = *(byte *)(*plVar9 + lVar22);
        if (bVar24 != pbVar12[lVar22]) {
          if ((&DAT_1400fd2b0)[bVar24] == (&DAT_1400fd2b0)[pbVar12[lVar22]]) goto LAB_140071a82;
          goto LAB_140071a5c;
        }
        if ((ulonglong)bVar24 != 0) goto LAB_140071a82;
        uVar16 = (ulonglong)uVar30;
        if ((*(ushort *)((longlong)puVar10[1] + uVar16 * 0x18 + 0x12) & 9) != 0) {
          FUN_1400117e0((longlong *)param_1);
          goto LAB_140071aed;
        }
        if (sVar20 == 1) break;
        if (puVar10[0xc] == 0) {
          iVar21 = -0x8000;
        }
        else {
          plVar9 = (longlong *)(*(longlong *)(uVar2 + 0x20) + 0x18);
          iVar21 = -1;
          do {
            iVar21 = iVar21 + 1;
            lVar22 = *plVar9;
            plVar9 = plVar9 + 4;
          } while (lVar22 != puVar10[0xc]);
        }
        uVar11 = *(undefined8 *)(*(longlong *)(uVar2 + 0x20) + (longlong)iVar21 * 0x20);
        uVar28 = (uint)(iVar21 == 1);
        FUN_1400c49f0((longlong *)param_1,uVar11,uVar28,&DAT_1400fd294);
        FUN_1400c4a70((longlong *)param_1,uVar11,uVar28);
        FUN_140082750((longlong *)param_1,
                      "UPDATE \"%w\".sqlite_master SET sql = sqlite_drop_column(%d, sql, %d) WHERE (type==\'table\' AND tbl_name=%Q COLLATE nocase)"
                      ,uVar11,(longlong)iVar21);
        FUN_1400c4910((longlong *)param_1,iVar21,2);
        FUN_1400c49f0((longlong *)param_1,uVar11,uVar28,"after drop column");
        if (((int)param_1[6] == 0) && ((*(byte *)(puVar10[1] + 0x12 + uVar16 * 0x18) & 0x20) == 0))
        {
          plVar9 = (longlong *)FUN_140073ba0((longlong *)param_1);
          iVar1 = *(int *)((longlong)param_1 + 0x34);
          *(int *)((longlong)param_1 + 0x34) = iVar1 + 1;
          FUN_1400741f0(param_1,iVar1,iVar21,puVar10,0x65);
          iVar7 = FUN_140073be0((longlong)plVar9,0x26,iVar1);
          iVar21 = (int)param_1[7];
          iVar25 = iVar21 + 1;
          *(int *)(param_1 + 7) = iVar25;
          if ((*(byte *)(puVar10 + 6) & 0x80) == 0) {
            FUN_1400534d0((longlong)plVar9,0x85,iVar1,iVar25);
            uVar8 = (uint)*(short *)((longlong)puVar10 + 0x36);
            iVar14 = uVar8 + (int)param_1[7];
            uVar28 = 0;
            lVar22 = 0;
          }
          else {
            plVar13 = puVar10 + 2;
            do {
              lVar22 = *plVar13;
              plVar13 = (longlong *)(lVar22 + 0x28);
            } while ((*(uint *)(lVar22 + 100) & 3) != 2);
            iVar14 = (uint)*(ushort *)(lVar22 + 0x60) + iVar25;
            *(int *)(param_1 + 7) = iVar14;
            if (*(short *)(lVar22 + 0x5e) == 0) {
              uVar28 = 0;
            }
            else {
              uVar8 = 0;
              do {
                FUN_140053550((longlong)plVar9,0x5c,iVar1,uVar8,iVar21 + 2 + uVar8);
                uVar8 = uVar8 + 1;
                uVar28 = (uint)*(ushort *)(lVar22 + 0x5e);
              } while (uVar8 < *(ushort *)(lVar22 + 0x5e));
              iVar14 = (int)param_1[7];
            }
            uVar8 = (uint)*(ushort *)((longlong)puVar10 + 0x36);
          }
          iVar14 = iVar14 + 1;
          *(int *)(param_1 + 7) = iVar14;
          if (0 < (short)uVar8) {
            uVar29 = 0;
            do {
              if ((uVar29 != uVar16) && ((*(byte *)(puVar10[1] + 0x12 + uVar29 * 0x18) & 0x20) == 0)
                 ) {
                if (lVar22 == 0) {
                  iVar26 = iVar21 + 2 + uVar28;
LAB_140071e82:
                  if (uVar29 == (longlong)*(short *)((longlong)puVar10 + 0x34)) {
                    FUN_1400534d0((longlong)plVar9,0x49,0,iVar26);
                  }
                  else {
                    FUN_14007ac70(plVar9,(longlong)puVar10,iVar1,(uint)uVar29,iVar26);
                  }
                  uVar28 = uVar28 + 1;
                  uVar8 = (uint)*(ushort *)((longlong)puVar10 + 0x36);
                }
                else {
                  uVar17 = (ulonglong)*(ushort *)(lVar22 + 0x60);
                  if (uVar17 != 0) {
                    uVar23 = 0;
                    do {
                      if (*(short *)(*(longlong *)(lVar22 + 8) + uVar23 * 2) == (short)uVar29)
                      goto LAB_140071e38;
                      uVar23 = uVar23 + 1;
                    } while (uVar17 != uVar23);
                    uVar23 = 0xffff;
LAB_140071e38:
                    sVar20 = (short)uVar23;
                    uVar23 = 0;
                    do {
                      if (*(short *)(*(longlong *)(lVar22 + 8) + uVar23 * 2) == (short)uVar30)
                      goto LAB_140071e54;
                      uVar23 = uVar23 + 1;
                    } while (uVar17 != uVar23);
                    uVar23 = 0xffff;
LAB_140071e54:
                    if ((int)(uint)*(ushort *)(lVar22 + 0x5e) <= (int)sVar20) {
                      iVar26 = (iVar21 + 2 + (int)sVar20) - (uint)((short)uVar23 < sVar20);
                      goto LAB_140071e82;
                    }
                  }
                }
              }
              uVar29 = uVar29 + 1;
            } while ((longlong)uVar29 < (longlong)(short)uVar8);
          }
          if (uVar28 == 0) {
            *(int *)(param_1 + 7) = (int)param_1[7] + 1;
            FUN_1400534d0((longlong)plVar9,0x49,0,iVar21 + 2);
            uVar28 = 1;
          }
          FUN_140053550((longlong)plVar9,0x5f,iVar21 + 2,uVar28,iVar14);
          if (lVar22 == 0) {
            FUN_140053550((longlong)plVar9,0x7e,iVar1,iVar14,iVar25);
          }
          else {
            FUN_140011af0(plVar9,0x88,iVar1,iVar14,iVar21 + 2,(uint)*(ushort *)(lVar22 + 0x5e));
          }
          if (0 < (longlong)(int)plVar9[0x13]) {
            *(undefined2 *)(plVar9[0x12] + -0x16 + (longlong)(int)plVar9[0x13] * 0x18) = 2;
          }
          FUN_1400534d0((longlong)plVar9,5,iVar1,iVar7 + 1);
          if (*(char *)(*plVar9 + 99) == '\0') {
            iVar21 = (int)plVar9[0x13] + -1;
            if (-1 < iVar7) {
              iVar21 = iVar7;
            }
            puVar18 = (undefined1 *)((longlong)iVar21 * 0x18 + plVar9[0x12]);
          }
          else {
            puVar18 = &DAT_14011eb68;
          }
          *(int *)(puVar18 + 8) = (int)plVar9[0x13];
        }
        goto LAB_140071aed;
      }
LAB_140071a5c:
      plVar9 = plVar9 + 3;
      uVar30 = uVar30 + 1;
    } while (uVar30 != (int)sVar20);
  }
  FUN_1400117e0((longlong *)param_1);
LAB_140071aed:
  if (*(longlong *)(uVar2 + 0x300) != 0) {
    FUN_14001cf80(uVar2,(ulonglong)pbVar12);
    goto LAB_14007187e;
  }
  if (pbVar12 < *(byte **)(uVar2 + 0x1f0)) {
    if (*(byte **)(uVar2 + 0x1e0) <= pbVar12) {
      *(undefined8 *)pbVar12 = *(undefined8 *)(uVar2 + 0x1d8);
      *(byte **)(uVar2 + 0x1d8) = pbVar12;
      goto LAB_14007187e;
    }
    if (*(byte **)(uVar2 + 0x1e8) <= pbVar12) {
      *(undefined8 *)pbVar12 = *(undefined8 *)(uVar2 + 0x1c8);
      *(byte **)(uVar2 + 0x1c8) = pbVar12;
      goto LAB_14007187e;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar21 = (*DAT_14011ca60)(pbVar12);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar21;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar12);
LAB_14007187e:
  FUN_1400504b0(uVar2,param_2);
  return;
}

