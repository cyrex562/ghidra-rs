
void analyzeOneTable(long *param_1,undefined8 *param_2,undefined8 *param_3,undefined4 param_4,
                    int param_5,int param_6)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined1 uVar4;
  char cVar5;
  ushort uVar6;
  uint uVar7;
  bool bVar8;
  bool bVar9;
  int iVar10;
  int iVar11;
  undefined4 uVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  int *piVar19;
  char *pcVar20;
  ulong uVar21;
  int iVar22;
  undefined8 *puVar23;
  undefined8 *puVar24;
  undefined4 *puVar25;
  undefined1 *puVar26;
  undefined8 *puVar27;
  long lVar28;
  ulong uVar29;
  long lVar30;
  long *plVar31;
  uint uVar32;
  undefined8 uVar33;
  long lVar34;
  long *plVar35;
  ulong uVar36;
  int local_a0;
  
  plVar31 = (long *)param_1[2];
  lVar34 = *param_1;
  iVar17 = param_5 + 9;
  iVar10 = (int)param_1[7];
  if ((int)param_1[7] <= param_5 + 9) {
    iVar10 = param_5 + 9;
  }
  *(int *)(param_1 + 7) = iVar10;
  if (plVar31 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar34 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar31 = (long *)sqlite3VdbeCreate(param_1);
  }
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (plVar31 == (long *)0x0) {
    return;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\0') {
    return;
  }
  uVar33 = *param_2;
  iVar10 = patternCompare(&DAT_01005b63,uVar33,&likeInfoNorm,0x5c);
  if (iVar10 == 0) {
    return;
  }
  if (param_2[0xc] == 0) {
    uVar21 = 0xffff8000;
  }
  else {
    uVar21 = 0xffffffff;
    plVar35 = (long *)(*(long *)(lVar34 + 0x20) + 0x18);
    do {
      lVar30 = *plVar35;
      uVar21 = (ulong)((int)uVar21 + 1);
      plVar35 = plVar35 + 4;
    } while (lVar30 != param_2[0xc]);
  }
  lVar30 = *param_1;
  if (((*(code **)(lVar30 + 0x1f0) == (code *)0x0) || (*(char *)(lVar30 + 0xc5) != '\0')) ||
     (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_010e6cc0:
    iVar10 = (int)uVar21;
    if ((iVar10 != 1) &&
       (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + (long)iVar10 * 0x20 + 8) + 0x11) != '\0'))
    {
      lockTable(param_1,uVar21,*(undefined4 *)(param_2 + 5),0,uVar33);
    }
    iVar11 = *(int *)((long)param_1 + 0x34);
    if (*(int *)((long)param_1 + 0x34) <= param_6 + 2) {
      iVar11 = param_6 + 2;
    }
    *(int *)((long)param_1 + 0x34) = iVar11;
    sqlite3OpenTable(param_1,param_6,uVar21,param_2,100);
    iVar11 = (int)plVar31[0x13];
    uVar33 = *param_2;
    if (iVar11 < *(int *)((long)plVar31 + 0x9c)) {
      puVar23 = (undefined8 *)(plVar31[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar31 + 0x13) = iVar11 + 1;
      *puVar23 = 0x74;
      *(int *)(puVar23 + 1) = param_5 + 6;
      *(undefined4 *)((long)puVar23 + 0xc) = 0;
      puVar23[2] = 0;
    }
    else {
      iVar11 = growOp3(plVar31,0x74,0,param_5 + 6,0);
    }
    iVar1 = param_5 + 4;
    if (*(char *)(*plVar31 + 99) == '\0') {
      if (iVar11 < 0) {
        iVar11 = (int)plVar31[0x13] + -1;
      }
      vdbeChangeP4Full(plVar31,plVar31[0x12] + (long)iVar11 * 0x18,uVar33,0);
    }
    puVar23 = (undefined8 *)param_2[2];
    bVar8 = true;
    if (puVar23 != (undefined8 *)0x0) {
      iVar11 = param_5 + 2;
      bVar8 = true;
      iVar2 = param_6 + 1;
      do {
        if ((param_3 == (undefined8 *)0x0) || (param_3 == puVar23)) {
          bVar9 = false;
          if (puVar23[9] != 0) {
            bVar9 = bVar8;
          }
          bVar8 = bVar9;
          if ((*(char *)(param_2 + 6) < '\0') && ((*(ushort *)((long)puVar23 + 99) & 3) == 2)) {
            uVar32 = (uint)*(ushort *)((long)puVar23 + 0x5e);
            uVar18 = (uint)*(ushort *)((long)puVar23 + 0x5e);
            uVar33 = *param_2;
          }
          else {
            uVar32 = (uint)*(ushort *)(puVar23 + 0xc);
            uVar18 = (uint)*(ushort *)(puVar23 + 0xc);
            uVar33 = *puVar23;
            if ((*(ushort *)((long)puVar23 + 99) >> 3 & 1) != 0) {
              uVar18 = (uint)*(ushort *)((long)puVar23 + 0x5e);
            }
          }
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar24 = (undefined8 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar24 = 0x74;
            puVar24[2] = 0;
            *(int *)(puVar24 + 1) = param_5 + 7;
            *(undefined4 *)((long)puVar24 + 0xc) = 0;
          }
          else {
            iVar16 = growOp3(plVar31,0x74,0,param_5 + 7,0);
          }
          if (*(char *)(*plVar31 + 99) == '\0') {
            if (iVar16 < 0) {
              iVar16 = (int)plVar31[0x13] + -1;
            }
            vdbeChangeP4Full(plVar31,plVar31[0x12] + (long)iVar16 * 0x18,uVar33,0);
          }
          uVar7 = uVar18 - 1;
          uVar29 = (ulong)uVar7;
          uVar12 = *(undefined4 *)(puVar23 + 0xb);
          iVar16 = (uVar18 - 1) + iVar17;
          iVar14 = (int)plVar31[0x13];
          iVar15 = *(int *)((long)plVar31 + 0x9c);
          iVar13 = (int)param_1[7];
          if ((int)param_1[7] <= iVar16) {
            iVar13 = iVar16;
          }
          *(int *)(param_1 + 7) = iVar13;
          if (iVar14 < iVar15) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar14 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar14 + 1;
            *puVar25 = 100;
            puVar25[1] = iVar2;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = uVar12;
            puVar25[3] = iVar10;
          }
          else {
            growOp3(plVar31,100,param_6 + 1,uVar12,uVar21);
          }
          plVar35 = (long *)param_1[2];
          piVar19 = (int *)sqlite3KeyInfoOfIndex(param_1,puVar23);
          if (piVar19 != (int *)0x0) {
            if (*(char *)(*plVar35 + 99) == '\0') {
              lVar30 = plVar35[0x12] + (long)(int)plVar35[0x13] * 0x18;
              *(undefined1 *)(lVar30 + -0x17) = 0xf7;
              *(int **)(lVar30 + -8) = piVar19;
            }
            else if ((*(long *)(*plVar35 + 0x2f8) == 0) &&
                    (iVar16 = *piVar19, *piVar19 = iVar16 + -1, iVar16 + -1 == 0)) {
              lVar30 = *(long *)(piVar19 + 4);
              if (lVar30 == 0) {
LAB_010e7b60:
                if (sqlite3Config != 0) {
                  iVar16 = (*DAT_01118580)();
                  sqlite3Stat = sqlite3Stat - iVar16;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(piVar19);
              }
              else if (*(long *)(lVar30 + 0x2f8) == 0) {
                if (*(int **)(lVar30 + 0x1e8) <= piVar19) goto LAB_010e7b60;
                if (piVar19 < *(int **)(lVar30 + 0x1d8)) {
                  if (piVar19 < *(int **)(lVar30 + 0x1e0)) goto LAB_010e7b60;
                  uVar33 = *(undefined8 *)(lVar30 + 0x1c0);
                  *(int **)(lVar30 + 0x1c0) = piVar19;
                  *(undefined8 *)piVar19 = uVar33;
                }
                else {
                  uVar33 = *(undefined8 *)(lVar30 + 0x1d0);
                  *(int **)(lVar30 + 0x1d0) = piVar19;
                  *(undefined8 *)piVar19 = uVar33;
                }
              }
              else {
                measureAllocationSize(lVar30,piVar19);
              }
            }
          }
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x46;
            puVar25[1] = uVar32;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = iVar11;
            puVar25[3] = 0;
          }
          else {
            growOp3(plVar31,0x46,uVar32,param_5 + 2,0);
          }
          iVar16 = (int)plVar31[0x13];
          uVar6 = *(ushort *)((long)puVar23 + 0x5e);
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x46;
            puVar25[1] = (uint)uVar6;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = param_5 + 3;
            puVar25[3] = 0;
          }
          else {
            growOp3(plVar31,0x46,uVar6,param_5 + 3,0);
          }
          local_a0 = (int)plVar31[0x13];
          if (local_a0 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)local_a0 * 0x18);
            *(int *)(plVar31 + 0x13) = local_a0 + 1;
            *puVar25 = 0x26;
            puVar25[1] = iVar2;
            *(undefined8 *)(puVar25 + 2) = 0;
            *(undefined8 *)(puVar25 + 4) = 0;
          }
          else {
            local_a0 = growOp3(plVar31,0x26,param_6 + 1,0,0);
          }
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = iVar1;
            *puVar25 = 0x60;
            puVar25[1] = iVar2;
            puVar25[3] = 1;
          }
          else {
            growOp3(plVar31,0x60,param_6 + 1,param_5 + 4,1);
          }
          iVar16 = (int)plVar31[0x13];
          uVar12 = *(undefined4 *)(lVar34 + 0x2d8);
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x46;
            puVar25[1] = uVar12;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = param_5 + 5;
            puVar25[3] = 0;
          }
          else {
            growOp3(plVar31,0x46,uVar12,param_5 + 5,0);
          }
          sqlite3VdbeAddFunctionCall(param_1,0,param_5 + 2,param_5 + 1,4,statInitFuncdef,0);
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar24 = (undefined8 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar24 = 0x46;
            puVar24[2] = 0;
            *(int *)(puVar24 + 1) = iVar11;
            *(undefined4 *)((long)puVar24 + 0xc) = 0;
          }
          else {
            growOp3(plVar31,0x46,0,param_5 + 2,0);
          }
          if (uVar18 < 2) {
            iVar16 = (int)plVar31[0x13];
          }
          else {
            iVar13 = *(int *)((long)param_1 + 0x44);
            iVar14 = iVar13 + -1;
            *(int *)((long)param_1 + 0x44) = iVar14;
            puVar24 = (undefined8 *)sqlite3DbMallocRawNN(lVar34,uVar29 << 2);
            if (puVar24 == (undefined8 *)0x0) goto LAB_010e6e1c;
            iVar16 = (int)plVar31[0x13];
            if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
              puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar16 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar16 + 1;
              *puVar26 = 0xb;
              *(undefined8 *)(puVar26 + 9) = 0;
              *(undefined8 *)(puVar26 + 1) = 0;
              *(undefined8 *)(puVar26 + 0x10) = 0;
            }
            else {
              growOp3(plVar31,0xb,0,0,0);
            }
            iVar16 = (int)plVar31[0x13];
            if (((uVar7 == 1) && (*(short *)((long)puVar23 + 0x5e) == 1)) &&
               (*(char *)((long)puVar23 + 0x62) != '\0')) {
              if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
                puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
                *(int *)(plVar31 + 0x13) = iVar16 + 1;
                *puVar25 = 0x33;
                puVar25[1] = iVar17;
                *(undefined8 *)(puVar25 + 4) = 0;
                puVar25[2] = iVar14;
                puVar25[3] = 0;
              }
              else {
                growOp3(plVar31,0x33,param_5 + 9,iVar13 + -1,0);
              }
            }
            uVar36 = 0;
            iVar15 = param_5 + 9;
            do {
              lVar30 = *param_1;
              uVar33 = *(undefined8 *)(puVar23[8] + uVar36 * 8);
              uVar4 = *(undefined1 *)(lVar30 + 0x60);
              cVar5 = *(char *)(lVar30 + 0xc5);
              lVar30 = sqlite3FindCollSeq(lVar30,uVar4,uVar33,cVar5);
              if ((cVar5 == '\0') && ((lVar30 == 0 || (*(long *)(lVar30 + 0x18) == 0)))) {
                lVar30 = sqlite3GetCollSeq(param_1,uVar4,lVar30,uVar33);
              }
              iVar22 = (int)plVar31[0x13];
              if (iVar22 < *(int *)((long)plVar31 + 0x9c)) {
                puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar22 * 0x18);
                *(int *)(plVar31 + 0x13) = iVar22 + 1;
                *puVar25 = 0x46;
                puVar25[1] = (int)uVar36;
                *(undefined8 *)(puVar25 + 4) = 0;
                puVar25[2] = iVar11;
                puVar25[3] = 0;
              }
              else {
                growOp3(plVar31,0x46,uVar36 & 0xffffffff,param_5 + 2,0);
              }
              iVar22 = (int)plVar31[0x13];
              if (iVar22 < *(int *)((long)plVar31 + 0x9c)) {
                puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar22 * 0x18);
                *(int *)(plVar31 + 0x13) = iVar22 + 1;
                *(undefined8 *)(puVar25 + 4) = 0;
                *puVar25 = 0x5c;
                puVar25[1] = iVar2;
                puVar25[2] = (int)uVar36;
                puVar25[3] = iVar1;
              }
              else {
                growOp3(plVar31,0x5c,param_6 + 1,uVar36 & 0xffffffff,param_5 + 4);
              }
              uVar12 = sqlite3VdbeAddOp4(plVar31,0x34,param_5 + 4,0,iVar15,lVar30,0xfffffffe);
              *(undefined4 *)((long)puVar24 + uVar36 * 4) = uVar12;
              uVar18 = *(uint *)(plVar31 + 0x13);
              if (0 < (int)uVar18) {
                *(undefined2 *)(plVar31[0x12] + (ulong)uVar18 * 0x18 + -0x16) = 0x80;
              }
              uVar36 = uVar36 + 1;
              iVar15 = iVar15 + 1;
            } while (uVar29 != uVar36);
            if ((int)uVar18 < *(int *)((long)plVar31 + 0x9c)) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)(int)uVar18 * 0x18);
              *(uint *)(plVar31 + 0x13) = uVar18 + 1;
              *puVar25 = 0x46;
              puVar25[3] = 0;
              puVar25[1] = uVar7;
              puVar25[2] = iVar11;
              *(undefined8 *)(puVar25 + 4) = 0;
            }
            else {
              growOp3(plVar31,0x46,uVar29,param_5 + 2,0);
            }
            iVar15 = (int)plVar31[0x13];
            if (iVar15 < *(int *)((long)plVar31 + 0x9c)) {
              puVar27 = (undefined8 *)(plVar31[0x12] + (long)iVar15 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar15 + 1;
              *puVar27 = 0xb;
              *(int *)(puVar27 + 1) = iVar14;
              *(undefined4 *)((long)puVar27 + 0xc) = 0;
              puVar27[2] = 0;
            }
            else {
              growOp3(plVar31,0xb,0,iVar13 + -1,0);
            }
            puVar26 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*plVar31 + 99) == '\0') {
              iVar14 = (int)plVar31[0x13];
              if (0 < iVar16) {
                iVar14 = iVar16;
              }
              puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar14 * 0x18 + -0x18);
            }
            uVar29 = 0;
            iVar14 = param_5 + 9;
            *(int *)(puVar26 + 8) = (int)plVar31[0x13];
            if ((int)uVar7 < 2) {
              uVar7 = 1;
            }
            do {
              puVar26 = &sqlite3VdbeGetOp_dummy;
              iVar15 = (int)plVar31[0x13];
              if (*(char *)(*plVar31 + 99) == '\0') {
                iVar3 = *(int *)((long)puVar24 + uVar29 * 4);
                iVar22 = iVar15 + -1;
                if (-1 < iVar3) {
                  iVar22 = iVar3;
                }
                puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar22 * 0x18);
              }
              iVar22 = *(int *)((long)plVar31 + 0x9c);
              *(int *)(puVar26 + 8) = iVar15;
              if (iVar15 < iVar22) {
                puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar15 * 0x18);
                *(int *)(plVar31 + 0x13) = iVar15 + 1;
                *puVar25 = 0x5c;
                puVar25[1] = iVar2;
                puVar25[2] = (int)uVar29;
                puVar25[3] = iVar14;
                *(undefined8 *)(puVar25 + 4) = 0;
              }
              else {
                growOp3(plVar31,0x5c,param_6 + 1,uVar29 & 0xffffffff,iVar14);
              }
              uVar29 = uVar29 + 1;
              iVar14 = iVar14 + 1;
            } while (uVar7 != uVar29);
            lVar30 = plVar31[3];
            if (*(int *)(lVar30 + 0x44) + *(int *)(lVar30 + 0x48) < 0) {
              resizeResolveLabel(lVar30,plVar31);
            }
            else {
              *(int *)(*(long *)(lVar30 + 0x50) + (long)-iVar13 * 4) = (int)plVar31[0x13];
            }
            if (*(long *)(lVar34 + 0x2f8) == 0) {
              if (puVar24 < *(undefined8 **)(lVar34 + 0x1e8)) {
                if (puVar24 < *(undefined8 **)(lVar34 + 0x1d8)) {
                  if (puVar24 < *(undefined8 **)(lVar34 + 0x1e0)) goto LAB_010e76cc;
                  uVar33 = *(undefined8 *)(lVar34 + 0x1c0);
                  *(undefined8 **)(lVar34 + 0x1c0) = puVar24;
                }
                else {
                  uVar33 = *(undefined8 *)(lVar34 + 0x1d0);
                  *(undefined8 **)(lVar34 + 0x1d0) = puVar24;
                }
                *puVar24 = uVar33;
              }
              else {
LAB_010e76cc:
                if (sqlite3Config != 0) {
                  iVar13 = (*DAT_01118580)(puVar24);
                  sqlite3Stat = sqlite3Stat - iVar13;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar24);
              }
            }
            else {
              measureAllocationSize(lVar34,puVar24);
            }
          }
          sqlite3VdbeAddFunctionCall(param_1,1,param_5 + 1,param_5 + 4,2,statPushFuncdef,0);
          iVar13 = (int)plVar31[0x13];
          if (*(int *)(lVar34 + 0x2d8) == 0) {
            if (iVar13 < *(int *)((long)plVar31 + 0x9c)) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar13 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar13 + 1;
              puVar25[2] = iVar16;
              puVar25[3] = 0;
              *puVar25 = 5;
              puVar25[1] = iVar2;
              *(undefined8 *)(puVar25 + 4) = 0;
            }
            else {
              growOp3(plVar31,5,param_6 + 1,iVar16,0);
            }
          }
          else {
            if (iVar13 < *(int *)((long)plVar31 + 0x9c)) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar13 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar13 + 1;
              *(undefined8 *)(puVar25 + 2) = 0;
              *(undefined8 *)(puVar25 + 4) = 0;
              *puVar25 = 0x32;
              puVar25[1] = iVar1;
            }
            else {
              iVar13 = growOp3(plVar31,0x32,param_5 + 4,0,0);
            }
            iVar14 = (int)plVar31[0x13];
            if (iVar14 < *(int *)((long)plVar31 + 0x9c)) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar14 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar14 + 1;
              *puVar25 = 0x12;
              puVar25[1] = iVar1;
              *(undefined8 *)(puVar25 + 2) = 0;
              *(undefined8 *)(puVar25 + 4) = 0;
            }
            else {
              iVar14 = growOp3(plVar31,0x12,param_5 + 4,0,0);
            }
            iVar15 = (int)plVar31[0x13];
            if (iVar15 < *(int *)((long)plVar31 + 0x9c)) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar15 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar15 + 1;
              *puVar25 = 0x1a;
              puVar25[1] = iVar2;
              *(undefined8 *)(puVar25 + 4) = 0;
              puVar25[2] = 0;
              puVar25[3] = iVar17;
            }
            else {
              iVar15 = growOp3(plVar31,0x1a,param_6 + 1,0,param_5 + 9);
            }
            if (*(char *)(*plVar31 + 99) == '\0') {
              lVar28 = plVar31[0x12] + (long)iVar15 * 0x18;
              *(undefined4 *)(lVar28 + 0x10) = 1;
              lVar30 = *plVar31;
              *(undefined1 *)(lVar28 + 1) = 0xfd;
              iVar22 = (int)plVar31[0x13];
              if (*(char *)(lVar30 + 99) != '\0') goto LAB_010e78bc;
              iVar3 = iVar22 + -1;
              if (-1 < iVar13) {
                iVar3 = iVar13;
              }
              puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar3 * 0x18);
            }
            else {
              iVar22 = (int)plVar31[0x13];
LAB_010e78bc:
              puVar26 = &sqlite3VdbeGetOp_dummy;
            }
            iVar13 = *(int *)((long)plVar31 + 0x9c);
            *(int *)(puVar26 + 8) = iVar22;
            if (iVar22 < iVar13) {
              puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar22 * 0x18);
              *(int *)(plVar31 + 0x13) = iVar22 + 1;
              *puVar25 = 5;
              puVar25[1] = iVar2;
              puVar25[2] = iVar16;
              puVar25[3] = 0;
              *(undefined8 *)(puVar25 + 4) = 0;
            }
            else {
              growOp3(plVar31,5,param_6 + 1,iVar16,0);
            }
            iVar16 = (int)plVar31[0x13];
            if (*(char *)(*plVar31 + 99) == '\0') {
              iVar13 = iVar16 + -1;
              if (-1 < iVar14) {
                iVar13 = iVar14;
              }
              iVar14 = iVar16 + -1;
              if (-1 < iVar15) {
                iVar14 = iVar15;
              }
              puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar14 * 0x18);
              *(int *)(plVar31[0x12] + (long)iVar13 * 0x18 + 8) = iVar16;
            }
            else {
              puVar26 = &sqlite3VdbeGetOp_dummy;
              DAT_0111a8a0 = iVar16;
            }
            *(int *)(puVar26 + 8) = iVar16;
          }
          sqlite3VdbeAddFunctionCall(param_1,0,param_5 + 1,param_5 + 8,1,statGetFuncdef,0);
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x5f;
            puVar25[1] = param_5 + 6;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = 3;
            puVar25[3] = iVar1;
          }
          else {
            iVar16 = growOp3(plVar31,0x5f,param_5 + 6,3,param_5 + 4);
          }
          if (*(char *)(*plVar31 + 99) == '\0') {
            if (iVar16 < 0) {
              iVar16 = (int)plVar31[0x13] + -1;
            }
            vdbeChangeP4Full(plVar31,plVar31[0x12] + (long)iVar16 * 0x18,&DAT_01004a7a,0);
          }
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x7d;
            puVar25[1] = param_4;
            puVar25[2] = param_5;
            puVar25[3] = 0;
            *(undefined8 *)(puVar25 + 4) = 0;
          }
          else {
            growOp3(plVar31,0x7d,param_4,param_5,0);
          }
          iVar16 = (int)plVar31[0x13];
          if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
            puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar16 * 0x18);
            *(int *)(plVar31 + 0x13) = iVar16 + 1;
            *puVar25 = 0x7e;
            puVar25[1] = param_4;
            *(undefined8 *)(puVar25 + 4) = 0;
            puVar25[2] = iVar1;
            puVar25[3] = param_5;
          }
          else {
            growOp3(plVar31,0x7e,param_4,param_5 + 4,param_5);
          }
          uVar18 = *(uint *)(plVar31 + 0x13);
          if (0 < (int)uVar18) {
            *(undefined2 *)(plVar31[0x12] + (ulong)uVar18 * 0x18 + -0x16) = 8;
          }
          puVar26 = &sqlite3VdbeGetOp_dummy;
          if (*(char *)(*plVar31 + 99) == '\0') {
            iVar16 = uVar18 - 1;
            if (-1 < local_a0) {
              iVar16 = local_a0;
            }
            puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar16 * 0x18);
          }
          *(uint *)(puVar26 + 8) = uVar18;
        }
LAB_010e6e1c:
        puVar23 = (undefined8 *)puVar23[5];
      } while (puVar23 != (undefined8 *)0x0);
    }
    if ((param_3 == (undefined8 *)0x0) && (bVar8)) {
      iVar17 = (int)plVar31[0x13];
      if (iVar17 < *(int *)((long)plVar31 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar17 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar17 + 1;
        *puVar25 = 0x60;
        puVar25[1] = param_6;
        *(undefined8 *)(puVar25 + 4) = 0;
        puVar25[2] = param_5 + 8;
        puVar25[3] = 0;
      }
      else {
        growOp3(plVar31,0x60,param_6,param_5 + 8,0);
      }
      iVar17 = (int)plVar31[0x13];
      if (iVar17 < *(int *)((long)plVar31 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar17 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar17 + 1;
        *puVar25 = 0x14;
        puVar25[1] = param_5 + 8;
        *(undefined8 *)(puVar25 + 2) = 0;
        *(undefined8 *)(puVar25 + 4) = 0;
      }
      else {
        iVar17 = growOp3(plVar31,0x14,param_5 + 8,0,0);
      }
      iVar10 = (int)plVar31[0x13];
      if (iVar10 < *(int *)((long)plVar31 + 0x9c)) {
        puVar23 = (undefined8 *)(plVar31[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar10 + 1;
        *puVar23 = 0x49;
        *(int *)(puVar23 + 1) = param_5 + 7;
        *(undefined4 *)((long)puVar23 + 0xc) = 0;
        puVar23[2] = 0;
      }
      else {
        growOp3(plVar31,0x49,0,param_5 + 7,0);
      }
      iVar10 = (int)plVar31[0x13];
      if (iVar10 < *(int *)((long)plVar31 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar10 + 1;
        puVar25[2] = 3;
        *puVar25 = 0x5f;
        puVar25[1] = param_5 + 6;
        puVar25[3] = iVar1;
        *(undefined8 *)(puVar25 + 4) = 0;
      }
      else {
        iVar10 = growOp3(plVar31,0x5f,param_5 + 6,3,param_5 + 4);
      }
      if (*(char *)(*plVar31 + 99) == '\0') {
        if (iVar10 < 0) {
          iVar10 = (int)plVar31[0x13] + -1;
        }
        vdbeChangeP4Full(plVar31,plVar31[0x12] + (long)iVar10 * 0x18,&DAT_01004a7a,0);
      }
      iVar10 = (int)plVar31[0x13];
      if (iVar10 < *(int *)((long)plVar31 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar10 + 1;
        *puVar25 = 0x7d;
        puVar25[1] = param_4;
        puVar25[2] = param_5;
        puVar25[3] = 0;
        *(undefined8 *)(puVar25 + 4) = 0;
      }
      else {
        growOp3(plVar31,0x7d,param_4,param_5,0);
      }
      iVar10 = (int)plVar31[0x13];
      if (iVar10 < *(int *)((long)plVar31 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar31[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar31 + 0x13) = iVar10 + 1;
        *puVar25 = 0x7e;
        puVar25[1] = param_4;
        puVar25[2] = iVar1;
        puVar25[3] = param_5;
        *(undefined8 *)(puVar25 + 4) = 0;
      }
      else {
        growOp3(plVar31,0x7e,param_4,param_5 + 4,param_5);
      }
      uVar18 = *(uint *)(plVar31 + 0x13);
      if (0 < (int)uVar18) {
        *(undefined2 *)(plVar31[0x12] + (ulong)uVar18 * 0x18 + -0x16) = 8;
      }
      if (*(char *)(*plVar31 + 99) == '\0') {
        iVar10 = uVar18 - 1;
        if (-1 < iVar17) {
          iVar10 = iVar17;
        }
        puVar26 = (undefined1 *)(plVar31[0x12] + (long)iVar10 * 0x18);
      }
      else {
        puVar26 = &sqlite3VdbeGetOp_dummy;
      }
      *(uint *)(puVar26 + 8) = uVar18;
    }
  }
  else {
    uVar18 = (**(code **)(lVar30 + 0x1f0))
                       (*(undefined8 *)(lVar30 + 0x1f8),0x1c,uVar33,0,
                        *(undefined8 *)
                         (*(long *)(lVar34 + 0x20) +
                         (-(uVar21 >> 0x1f) & 0xffffffe000000000 | uVar21 << 5)),param_1[0x2a]);
    if (uVar18 == 1) {
      uVar12 = 0x17;
      pcVar20 = "not authorized";
    }
    else {
      if ((uVar18 & 0xfffffffd) == 0) {
        if (uVar18 != 0) {
          return;
        }
        uVar33 = *param_2;
        goto LAB_010e6cc0;
      }
      uVar12 = 1;
      pcVar20 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar20);
    *(undefined4 *)(param_1 + 3) = uVar12;
  }
  return;
}

