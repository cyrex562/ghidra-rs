
void sqlite3FindInIndex(long *param_1,long param_2,uint param_3,int *param_4,long param_5,
                       int *param_6)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 uVar4;
  char cVar5;
  ushort uVar6;
  short sVar7;
  uint uVar8;
  bool bVar9;
  byte bVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int *piVar15;
  long lVar16;
  undefined8 *puVar17;
  undefined1 uVar18;
  char *pcVar19;
  byte bVar20;
  undefined4 *puVar21;
  char *pcVar22;
  ulong uVar23;
  char cVar24;
  ulong uVar25;
  int *piVar26;
  char *pcVar27;
  undefined1 *puVar28;
  ulong uVar29;
  uint *puVar30;
  ulong uVar31;
  uint *puVar32;
  ulong uVar33;
  uint *puVar35;
  byte *pbVar34;
  byte *pbVar36;
  uint uVar37;
  long lVar38;
  long lVar39;
  int iVar40;
  undefined8 uVar41;
  long *plVar42;
  byte bVar43;
  usize len;
  ulong uVar44;
  undefined8 *puVar45;
  uint uVar46;
  int iVar47;
  long *plVar48;
  long *plVar49;
  undefined2 *puVar50;
  undefined8 uVar51;
  int local_d8;
  byte local_94 [4];
  undefined1 local_90 [4];
  int local_8c;
  code *local_88;
  code *local_80;
  undefined8 *local_78;
  short local_6c;
  undefined4 local_68;
  
  iVar3 = *(int *)((long)param_1 + 0x34);
  plVar49 = (long *)param_1[2];
  *(int *)((long)param_1 + 0x34) = iVar3 + 1;
  if (plVar49 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar49 = (long *)sqlite3VdbeCreate(param_1);
  }
  piVar15 = param_4;
  if ((param_4 != (int *)0x0) && ((*(byte *)(param_2 + 5) >> 3 & 1) != 0)) {
    puVar32 = *(uint **)(*(long *)(param_2 + 0x20) + 0x20);
    uVar46 = *puVar32;
    if ((int)uVar46 < 1) {
      uVar25 = 0;
    }
    else {
      uVar25 = 0;
      do {
        puVar35 = puVar32 + uVar25 * 6 + 2;
        while( true ) {
          pbVar34 = *(byte **)puVar35;
          bVar43 = *pbVar34;
          if (1 < bVar43 - 0xac) break;
          puVar35 = (uint *)(pbVar34 + 0x10);
        }
        if (bVar43 == 0xaf) {
          bVar43 = pbVar34[2];
        }
        uVar37 = (uint)bVar43;
        if (((2 < uVar37 - 0x98) && (uVar37 != 0x74)) &&
           (((uVar37 != 0xa6 || (((pbVar34[6] >> 4 & 1) != 0 || (*(long *)(pbVar34 + 0x40) == 0))))
            || ((-1 < (long)*(short *)(pbVar34 + 0x30) &&
                ((lVar38 = *(long *)(*(long *)(pbVar34 + 0x40) + 8), lVar38 != 0 &&
                 ((*(byte *)(lVar38 + (long)*(short *)(pbVar34 + 0x30) * 0x10 + 8) & 0xf) == 0))))))
           )) goto LAB_010a760c;
        uVar25 = uVar25 + 1;
      } while (uVar25 != uVar46);
      uVar25 = (ulong)uVar46;
    }
LAB_010a760c:
    piVar15 = (int *)0x0;
    if ((uint)uVar25 != uVar46) {
      piVar15 = param_4;
    }
  }
  if (((((((int)param_1[6] == 0) && ((*(uint *)(param_2 + 4) & 0x820) == 0x800)) &&
        (lVar38 = *(long *)(param_2 + 0x20), *(long *)(lVar38 + 0x50) == 0)) &&
       (((*(byte *)(lVar38 + 4) & 9) == 0 && (*(long *)(lVar38 + 0x60) == 0)))) &&
      (*(long *)(lVar38 + 0x30) == 0)) &&
     (((piVar26 = *(int **)(lVar38 + 0x28), *piVar26 == 1 && (*(long *)(piVar26 + 0xc) == 0)) &&
      (puVar45 = *(undefined8 **)(piVar26 + 10), *(char *)((long)puVar45 + 0x3f) != '\x01')))) {
    puVar32 = *(uint **)(lVar38 + 0x20);
    puVar35 = puVar32 + 2;
    uVar46 = *puVar32;
    uVar25 = (ulong)uVar46;
    if (0 < (int)uVar46) {
      puVar30 = puVar35;
      uVar29 = uVar25;
      do {
        if (**(char **)puVar30 != -0x5a) goto LAB_010a7688;
        uVar29 = uVar29 - 1;
        puVar30 = puVar30 + 6;
      } while (uVar29 != 0);
      if (lVar38 == 0) goto LAB_010a7688;
    }
    if (puVar45[0xc] == 0) {
      uVar37 = 0xffff8000;
    }
    else {
      uVar37 = 0xffffffff;
      plVar48 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
      do {
        lVar38 = *plVar48;
        uVar37 = uVar37 + 1;
        plVar48 = plVar48 + 4;
      } while (lVar38 != puVar45[0xc]);
    }
    uVar8 = 1 << (ulong)(uVar37 & 0x1f);
    plVar48 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar48 = (long *)param_1[0x14];
    }
    if ((*(uint *)((long)plVar48 + 0x74) & uVar8) == 0) {
      *(uint *)((long)plVar48 + 0x74) = *(uint *)((long)plVar48 + 0x74) | uVar8;
      if (uVar37 != 1) goto LAB_010a83f0;
      sqlite3OpenTempDatabase();
    }
    else if (uVar37 != 1) {
LAB_010a83f0:
      if (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + (long)(int)uVar37 * 0x20 + 8) + 0x11) !=
          '\0') {
        lockTable(param_1,uVar37,*(undefined4 *)(puVar45 + 5),0,*puVar45);
      }
    }
    if (uVar46 != 1) {
      if (0 < (int)uVar46) goto LAB_010a848c;
LAB_010a85bc:
      puVar45 = (undefined8 *)puVar45[2];
      if (puVar45 != (undefined8 *)0x0) {
        uVar29 = -1L << (uVar25 & 0x3f);
        do {
          uVar6 = *(ushort *)(puVar45 + 0xc);
          if (((((int)uVar46 <= (int)(uint)uVar6) && (uVar6 < 0x3f)) && (puVar45[9] == 0)) &&
             ((param_3 < 4 ||
              (((int)(uint)*(ushort *)((long)puVar45 + 0x5e) <= (int)uVar46 &&
               ((uVar6 <= uVar46 || (*(char *)((long)puVar45 + 0x62) != '\0')))))))) {
            uVar33 = uVar29;
            if (0 < (int)uVar46) {
              uVar44 = 0;
              uVar33 = 0;
              do {
                pcVar22 = *(char **)(param_2 + 0x10);
                cVar5 = *pcVar22;
                cVar24 = cVar5;
                if (cVar5 == -0x51) {
                  cVar24 = pcVar22[2];
                }
                pcVar27 = pcVar22;
                if (cVar24 == -0x50) {
LAB_010a8688:
                  if (1 < **(int **)(pcVar27 + 0x20)) {
                    if ((cVar5 == -0x77) || (pcVar22[2] == -0x77)) {
                      pcVar22 = *(char **)(pcVar22 + 0x20);
                    }
                    pcVar22 = *(char **)(*(long *)(pcVar22 + 0x20) + uVar44 * 0x18 + 8);
                  }
                }
                else if (cVar24 == -0x77) {
                  pcVar27 = *(char **)(pcVar22 + 0x20);
                  goto LAB_010a8688;
                }
                pcVar27 = *(char **)(puVar35 + uVar44 * 6);
                if ((pcVar22[5] & 1U) == 0) {
                  pcVar22 = pcVar27;
                  if (((pcVar27 != (char *)0x0) && ((pcVar27[5] & 1U) != 0)) ||
                     (puVar17 = (undefined8 *)sqlite3ExprCollSeq(param_1),
                     puVar17 == (undefined8 *)0x0)) goto LAB_010a8700;
                }
                else {
LAB_010a8700:
                  puVar17 = (undefined8 *)sqlite3ExprCollSeq(param_1,pcVar22);
                }
                uVar23 = 0;
LAB_010a872c:
                if (*(short *)(puVar45[1] + uVar23 * 2) != *(short *)(pcVar27 + 0x30))
                goto LAB_010a8720;
                if (puVar17 != (undefined8 *)0x0) {
                  pbVar34 = (byte *)*puVar17;
                  pbVar36 = *(byte **)(puVar45[8] + uVar23 * 8);
                  do {
                    bVar43 = *pbVar34;
                    if (bVar43 == *pbVar36) {
                      if (bVar43 == 0) break;
                    }
                    else if (sqlite3UpperToLower[bVar43] != sqlite3UpperToLower[*pbVar36])
                    goto LAB_010a8720;
                    pbVar34 = pbVar34 + 1;
                    pbVar36 = pbVar36 + 1;
                  } while( true );
                }
                if ((uVar46 == (uint)uVar23) ||
                   (uVar31 = 1L << (uVar23 & 0x3f), (uVar31 & uVar33) != 0)) break;
                if (param_5 != 0) {
                  *(uint *)(param_5 + uVar44 * 4) = (uint)uVar23;
                }
                uVar44 = uVar44 + 1;
                uVar33 = uVar31 | uVar33;
              } while (uVar44 != uVar25);
LAB_010a85dc:
              uVar33 = uVar33 ^ uVar29;
            }
            if (uVar33 == 0xffffffffffffffff) {
              iVar14 = (int)plVar49[0x13];
              if (iVar14 < *(int *)((long)plVar49 + 0x9c)) {
                puVar28 = (undefined1 *)(plVar49[0x12] + (long)iVar14 * 0x18);
                *(int *)(plVar49 + 0x13) = iVar14 + 1;
                *puVar28 = 0x11;
                *(undefined8 *)(puVar28 + 9) = 0;
                *(undefined8 *)(puVar28 + 1) = 0;
                *(undefined8 *)(puVar28 + 0x10) = 0;
              }
              else {
                iVar14 = growOp3(plVar49,0x11,0,0,0);
              }
              sqlite3VdbeExplain(param_1,0,"USING INDEX %s FOR IN-OPERATOR",*puVar45);
              iVar12 = (int)plVar49[0x13];
              uVar4 = *(undefined4 *)(puVar45 + 0xb);
              if (iVar12 < *(int *)((long)plVar49 + 0x9c)) {
                puVar21 = (undefined4 *)(plVar49[0x12] + (long)iVar12 * 0x18);
                *(int *)(plVar49 + 0x13) = iVar12 + 1;
                *puVar21 = 100;
                puVar21[1] = iVar3;
                puVar21[2] = uVar4;
                puVar21[3] = uVar37;
                *(undefined8 *)(puVar21 + 4) = 0;
              }
              else {
                growOp3(plVar49,100,iVar3,uVar4,uVar37);
              }
              plVar48 = (long *)param_1[2];
              piVar26 = (int *)sqlite3KeyInfoOfIndex(param_1,puVar45);
              if (piVar26 != (int *)0x0) {
                if (*(char *)(*plVar48 + 99) == '\0') {
                  lVar38 = plVar48[0x12] + (long)(int)plVar48[0x13] * 0x18;
                  *(undefined1 *)(lVar38 + -0x17) = 0xf7;
                  *(int **)(lVar38 + -8) = piVar26;
                }
                else if ((*(long *)(*plVar48 + 0x2f8) == 0) &&
                        (iVar12 = *piVar26, *piVar26 = iVar12 + -1, iVar12 + -1 == 0)) {
                  lVar38 = *(long *)(piVar26 + 4);
                  if (lVar38 == 0) {
LAB_010a8a28:
                    if (sqlite3Config != 0) {
                      iVar12 = (*DAT_01118580)(piVar26);
                      sqlite3Stat = sqlite3Stat - iVar12;
                      DAT_0111a540 = DAT_0111a540 + -1;
                    }
                    (*DAT_01118570)(piVar26);
                  }
                  else if (*(long *)(lVar38 + 0x2f8) == 0) {
                    if (*(int **)(lVar38 + 0x1e8) <= piVar26) goto LAB_010a8a28;
                    if (piVar26 < *(int **)(lVar38 + 0x1d8)) {
                      if (piVar26 < *(int **)(lVar38 + 0x1e0)) goto LAB_010a8a28;
                      *(undefined8 *)piVar26 = *(undefined8 *)(lVar38 + 0x1c0);
                      *(int **)(lVar38 + 0x1c0) = piVar26;
                    }
                    else {
                      *(undefined8 *)piVar26 = *(undefined8 *)(lVar38 + 0x1d0);
                      *(int **)(lVar38 + 0x1d0) = piVar26;
                    }
                  }
                  else {
                    measureAllocationSize(lVar38,piVar26);
                  }
                }
              }
              bVar43 = *(byte *)puVar45[7];
              if (piVar15 != (int *)0x0) {
                iVar12 = (int)param_1[7] + 1;
                *(int *)(param_1 + 7) = iVar12;
                *piVar15 = iVar12;
                if (uVar46 == 1) {
                  sqlite3SetHasNullFlag(plVar49,iVar3);
                }
              }
              iVar12 = bVar43 + 3;
              if (*(char *)(*plVar49 + 99) == '\0') {
                iVar13 = (int)plVar49[0x13] + -1;
                if (-1 < iVar14) {
                  iVar13 = iVar14;
                }
                puVar28 = (undefined1 *)(plVar49[0x12] + (long)iVar13 * 0x18);
              }
              else {
                puVar28 = &sqlite3VdbeGetOp_dummy;
              }
              *(int *)(puVar28 + 8) = (int)plVar49[0x13];
              goto LAB_010a8220;
            }
          }
          puVar45 = (undefined8 *)puVar45[5];
        } while (puVar45 != (undefined8 *)0x0);
      }
      goto LAB_010a7688;
    }
    if (-1 < *(short *)(*(long *)puVar35 + 0x30)) {
LAB_010a848c:
      pcVar22 = *(char **)(param_2 + 0x10);
      lVar38 = 8;
      uVar29 = 1;
      cVar5 = *pcVar22;
      do {
        cVar24 = cVar5;
        if (cVar5 == -0x51) {
          cVar24 = pcVar22[2];
        }
        pcVar27 = pcVar22;
        pcVar19 = pcVar22;
        if (cVar24 == -0x50) {
LAB_010a84d0:
          if (1 < **(int **)(pcVar27 + 0x20)) {
            if ((cVar5 == -0x77) || (pcVar27 = pcVar22, pcVar22[2] == -0x77)) {
              pcVar27 = *(char **)(pcVar22 + 0x20);
            }
            pcVar19 = *(char **)(*(long *)(pcVar27 + 0x20) + lVar38);
          }
        }
        else if (cVar24 == -0x77) {
          pcVar27 = *(char **)(pcVar22 + 0x20);
          goto LAB_010a84d0;
        }
        sVar7 = *(short *)(*(long *)((long)puVar32 + lVar38) + 0x30);
        if (((long)sVar7 < 0) || (*(short *)((long)puVar45 + 0x36) <= sVar7)) {
          bVar43 = 0x44;
        }
        else {
          bVar43 = *(byte *)(puVar45[1] + (long)sVar7 * 0x10 + 9);
        }
        bVar10 = sqlite3ExprAffinity(pcVar19);
        if ((bVar43 < 0x41) || (bVar10 < 0x41)) {
          bVar20 = bVar43;
          if (0x40 < bVar10) {
            bVar20 = bVar10;
          }
          bVar20 = bVar20 | 0x40;
        }
        else {
          bVar20 = 0x43;
          if (bVar10 < 0x43 && bVar43 < 0x43) {
            bVar20 = 0x41;
          }
        }
        bVar9 = (bVar20 + 0xbf & 0xfe) == 0;
        if (uVar25 <= uVar29) break;
        uVar29 = uVar29 + 1;
        lVar38 = lVar38 + 0x18;
      } while (bVar9 || 0x42 < bVar43);
      if (!bVar9 && 0x42 >= bVar43) goto LAB_010a7688;
      goto LAB_010a85bc;
    }
    iVar14 = (int)plVar49[0x13];
    if (iVar14 < *(int *)((long)plVar49 + 0x9c)) {
      puVar28 = (undefined1 *)(plVar49[0x12] + (long)iVar14 * 0x18);
      *(int *)(plVar49 + 0x13) = iVar14 + 1;
      *puVar28 = 0x11;
      *(undefined8 *)(puVar28 + 9) = 0;
      *(undefined8 *)(puVar28 + 1) = 0;
      *(undefined8 *)(puVar28 + 0x10) = 0;
    }
    else {
      iVar14 = growOp3(plVar49,0x11,0,0,0);
    }
    sqlite3OpenTable(param_1,iVar3,uVar37,puVar45,100);
    sqlite3VdbeExplain(param_1,0,"USING ROWID SEARCH ON TABLE %s FOR IN-OPERATOR",*puVar45);
    if (*(char *)(*plVar49 + 99) == '\0') {
      iVar12 = (int)plVar49[0x13] + -1;
      if (-1 < iVar14) {
        iVar12 = iVar14;
      }
      puVar28 = (undefined1 *)(plVar49[0x12] + (long)iVar12 * 0x18);
    }
    else {
      puVar28 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar28 + 8) = (int)plVar49[0x13];
    iVar12 = 1;
  }
  else {
LAB_010a7688:
    if (((param_3 & 1) != 0) && ((*(byte *)(param_2 + 5) >> 3 & 1) == 0)) {
      local_68 = 0;
      uVar41 = *(undefined8 *)(param_2 + 0x10);
      *(undefined8 *)(param_2 + 0x10) = 0;
      local_6c = 1;
      local_88 = exprNodeIsConstant;
      local_80 = sqlite3SelectWalkFail;
      walkExpr(local_90,param_2);
      *(undefined8 *)(param_2 + 0x10) = uVar41;
      if ((local_6c == 0) || (**(int **)(param_2 + 0x20) < 3)) {
        iVar12 = 5;
        goto LAB_010a8220;
      }
    }
    lVar38 = param_1[0x17];
    if (param_3 < 4) {
      if (piVar15 == (int *)0x0) {
        iVar14 = 0;
      }
      else {
        iVar14 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar14;
        *piVar15 = iVar14;
      }
    }
    else {
      iVar14 = 0;
      *(undefined4 *)(param_1 + 0x17) = 0;
    }
    uVar46 = *(uint *)(param_2 + 4);
    plVar48 = (long *)param_1[2];
    if (((uVar46 >> 5 & 1) == 0) && ((int)param_1[8] == 0)) {
      if ((uVar46 >> 0x19 & 1) == 0) {
        *(uint *)(param_2 + 4) = uVar46 | 0x2000000;
        iVar12 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar12;
        *(int *)(param_2 + 0x44) = iVar12;
        iVar13 = (int)plVar48[0x13];
        if (iVar13 < *(int *)((long)plVar48 + 0x9c)) {
          puVar45 = (undefined8 *)(plVar48[0x12] + (long)iVar13 * 0x18);
          iVar13 = iVar13 + 1;
          *(int *)(plVar48 + 0x13) = iVar13;
          *puVar45 = 0x46;
          *(int *)(puVar45 + 1) = iVar12;
          *(undefined4 *)((long)puVar45 + 0xc) = 0;
          puVar45[2] = 0;
        }
        else {
          iVar13 = growOp3(plVar48,0x46,0,iVar12,0);
          iVar13 = iVar13 + 1;
        }
        *(int *)(param_2 + 0x40) = iVar13;
        iVar12 = (int)plVar48[0x13];
        if (iVar12 < *(int *)((long)plVar48 + 0x9c)) {
          puVar28 = (undefined1 *)(plVar48[0x12] + (long)iVar12 * 0x18);
          *(int *)(plVar48 + 0x13) = iVar12 + 1;
          *puVar28 = 0x11;
          *(undefined8 *)(puVar28 + 9) = 0;
          *(undefined8 *)(puVar28 + 1) = 0;
          *(undefined8 *)(puVar28 + 0x10) = 0;
        }
        else {
          iVar12 = growOp3(plVar48,0x11,0,0,0);
        }
        goto LAB_010a775c;
      }
      iVar12 = (int)plVar48[0x13];
      if (iVar12 < *(int *)((long)plVar48 + 0x9c)) {
        puVar28 = (undefined1 *)(plVar48[0x12] + (long)iVar12 * 0x18);
        *(int *)(plVar48 + 0x13) = iVar12 + 1;
        *puVar28 = 0x11;
        *(undefined8 *)(puVar28 + 9) = 0;
        *(undefined8 *)(puVar28 + 1) = 0;
        *(undefined8 *)(puVar28 + 0x10) = 0;
      }
      else {
        iVar12 = growOp3(plVar48,0x11,0,0,0);
      }
      if ((*(byte *)(param_2 + 5) >> 3 & 1) != 0) {
        sqlite3VdbeExplain(param_1,0,"REUSE LIST SUBQUERY %d",
                           *(undefined4 *)(*(long *)(param_2 + 0x20) + 0x10));
      }
      iVar13 = (int)plVar48[0x13];
      uVar4 = *(undefined4 *)(param_2 + 0x40);
      uVar2 = *(undefined4 *)(param_2 + 0x44);
      if (iVar13 < *(int *)((long)plVar48 + 0x9c)) {
        puVar21 = (undefined4 *)(plVar48[0x12] + (long)iVar13 * 0x18);
        *(int *)(plVar48 + 0x13) = iVar13 + 1;
        *puVar21 = 0xc;
        puVar21[1] = uVar2;
        puVar21[2] = uVar4;
        puVar21[3] = 0;
        *(undefined8 *)(puVar21 + 4) = 0;
      }
      else {
        growOp3(plVar48,0xc,uVar2,uVar4,0);
      }
      iVar13 = (int)plVar48[0x13];
      uVar4 = *(undefined4 *)(param_2 + 0x2c);
      if (iVar13 < *(int *)((long)plVar48 + 0x9c)) {
        puVar21 = (undefined4 *)(plVar48[0x12] + (long)iVar13 * 0x18);
        *(int *)(plVar48 + 0x13) = iVar13 + 1;
        *puVar21 = 0x70;
        puVar21[1] = iVar3;
        puVar21[2] = uVar4;
        puVar21[3] = 0;
        *(undefined8 *)(puVar21 + 4) = 0;
      }
      else {
        growOp3(plVar48,0x70,iVar3,uVar4,0);
      }
      iVar13 = (int)plVar48[0x13];
      if (*(char *)(*plVar48 + 99) == '\0') {
        iVar47 = iVar13 + -1;
        if (-1 < iVar12) {
          iVar47 = iVar12;
        }
        *(int *)(plVar48[0x12] + (long)iVar47 * 0x18 + 8) = iVar13;
      }
      else {
        DAT_0111a8a0 = iVar13;
      }
    }
    else {
      iVar12 = 0;
LAB_010a775c:
      pcVar22 = *(char **)(param_2 + 0x10);
      cVar5 = *pcVar22;
      if (cVar5 == -0x51) {
        cVar5 = pcVar22[2];
      }
      pcVar27 = pcVar22;
      if (cVar5 == -0x50) {
LAB_010a7788:
        uVar46 = **(uint **)(pcVar27 + 0x20);
      }
      else {
        if (cVar5 == -0x77) {
          pcVar27 = *(char **)(pcVar22 + 0x20);
          goto LAB_010a7788;
        }
        uVar46 = 1;
      }
      *(int *)(param_2 + 0x2c) = iVar3;
      local_d8 = (int)plVar48[0x13];
      if (local_d8 < *(int *)((long)plVar48 + 0x9c)) {
        puVar21 = (undefined4 *)(plVar48[0x12] + (long)local_d8 * 0x18);
        *(int *)(plVar48 + 0x13) = local_d8 + 1;
        *puVar21 = 0x73;
        puVar21[1] = iVar3;
        puVar21[2] = uVar46;
        puVar21[3] = 0;
        *(undefined8 *)(puVar21 + 4) = 0;
      }
      else {
        local_d8 = growOp3(plVar48,0x73,iVar3,uVar46,0);
      }
      iVar13 = uVar46 + 1;
      lVar39 = *param_1;
      len = (usize)(int)(iVar13 + uVar46 * 8);
      piVar15 = (int *)sqlite3DbMallocRawNN(lVar39,len + 0x28);
      if (piVar15 == (int *)0x0) {
        if ((*(char *)(lVar39 + 99) == '\0') && (*(char *)(lVar39 + 100) == '\0')) {
          *(undefined1 *)(lVar39 + 99) = 1;
          if (0 < *(int *)(lVar39 + 0xdc)) {
            *(undefined4 *)(lVar39 + 400) = 1;
          }
          *(undefined2 *)(lVar39 + 0x19c) = 0;
          *(int *)(lVar39 + 0x198) = *(int *)(lVar39 + 0x198) + 1;
          if (*(long *)(lVar39 + 0x158) != 0) {
            *(undefined4 *)(*(long *)(lVar39 + 0x158) + 0x18) = 7;
          }
        }
      }
      else {
        *(short *)((long)piVar15 + 6) = (short)uVar46;
        *(short *)(piVar15 + 2) = (short)iVar13;
        *(int **)(piVar15 + 6) = piVar15 + (long)iVar13 * 2 + 8;
        uVar18 = *(undefined1 *)(lVar39 + 0x60);
        *(long *)(piVar15 + 4) = lVar39;
        *(undefined1 *)(piVar15 + 1) = uVar18;
        *piVar15 = 1;
        fastMemset((____u8)(piVar15 + 10),0,len);
      }
      piVar26 = *(int **)(param_2 + 0x20);
      if ((*(byte *)(param_2 + 5) >> 3 & 1) == 0) {
        if (piVar26 != (int *)0x0) {
          local_94[0] = sqlite3ExprAffinity(pcVar22);
          if (local_94[0] < 0x41) {
            local_94[0] = 0x41;
          }
          else if (local_94[0] == 0x45) {
            local_94[0] = 0x43;
          }
          if (piVar15 != (int *)0x0) {
            uVar41 = sqlite3ExprCollSeq(param_1,*(undefined8 *)(param_2 + 0x10));
            *(undefined8 *)(piVar15 + 8) = uVar41;
          }
          cVar5 = *(char *)((long)param_1 + 0x1f);
          if (cVar5 == '\0') {
            iVar13 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar13;
LAB_010a7a60:
            iVar47 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar47;
          }
          else {
            *(byte *)((long)param_1 + 0x1f) = cVar5 - 1U;
            iVar13 = *(int *)((long)param_1 + (ulong)(byte)(cVar5 - 1U) * 4 + 200);
            if (cVar5 == '\x01') goto LAB_010a7a60;
            *(byte *)((long)param_1 + 0x1f) = cVar5 - 2U;
            iVar47 = *(int *)((long)param_1 + (ulong)(byte)(cVar5 - 2U) * 4 + 200);
          }
          if (0 < *piVar26) {
            plVar42 = (long *)(piVar26 + 2);
            iVar40 = *piVar26 + 1;
            do {
              lVar39 = *plVar42;
              if (iVar12 != 0) {
                local_6c = 1;
                local_68 = 0;
                local_88 = exprNodeIsConstant;
                local_80 = sqlite3SelectWalkFail;
                if ((lVar39 != 0) && (walkExpr(local_90,lVar39), local_6c == 0)) {
                  if (*(char *)(*plVar48 + 99) == '\0') {
                    puVar50 = (undefined2 *)(plVar48[0x12] + (long)iVar12 * 0x18);
                    freeP4(*plVar48,(long)*(char *)((long)puVar50 + 1),*(undefined8 *)(puVar50 + 8))
                    ;
                    *(undefined8 *)(puVar50 + 8) = 0;
                    *puVar50 = 0xb3;
                  }
                  iVar12 = 0;
                  *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfdffffff;
                }
              }
              if ((param_1[2] != 0) &&
                 (iVar11 = sqlite3ExprCodeTarget(param_1,lVar39,iVar13), iVar11 != iVar13)) {
                if ((lVar39 == 0) || ((*(byte *)(lVar39 + 6) >> 5 & 1) == 0)) {
                  uVar18 = 0x4f;
                }
                else {
                  uVar18 = 0x4e;
                }
                lVar39 = param_1[2];
                iVar1 = *(int *)(lVar39 + 0x98);
                if (iVar1 < *(int *)(lVar39 + 0x9c)) {
                  puVar28 = (undefined1 *)(*(long *)(lVar39 + 0x90) + (long)iVar1 * 0x18);
                  *(int *)(lVar39 + 0x98) = iVar1 + 1;
                  *puVar28 = uVar18;
                  *(undefined2 *)(puVar28 + 2) = 0;
                  *(int *)(puVar28 + 4) = iVar11;
                  *(int *)(puVar28 + 8) = iVar13;
                  *(undefined4 *)(puVar28 + 0xc) = 0;
                  *(undefined8 *)(puVar28 + 0x10) = 0;
                  puVar28[1] = 0;
                }
                else {
                  growOp3();
                }
              }
              iVar11 = (int)plVar48[0x13];
              if (iVar11 < *(int *)((long)plVar48 + 0x9c)) {
                puVar21 = (undefined4 *)(plVar48[0x12] + (long)iVar11 * 0x18);
                *(int *)(plVar48 + 0x13) = iVar11 + 1;
                *puVar21 = 0x5f;
                puVar21[1] = iVar13;
                puVar21[2] = 1;
                puVar21[3] = iVar47;
                *(undefined8 *)(puVar21 + 4) = 0;
              }
              else {
                iVar11 = growOp3(plVar48,0x5f,iVar13,1,iVar47);
              }
              if (*(char *)(*plVar48 + 99) == '\0') {
                if (iVar11 < 0) {
                  iVar11 = (int)plVar48[0x13] + -1;
                }
                vdbeChangeP4Full(plVar48,plVar48[0x12] + (long)iVar11 * 0x18,local_94,1);
              }
              iVar11 = (int)plVar48[0x13];
              if (iVar11 < *(int *)((long)plVar48 + 0x9c)) {
                puVar21 = (undefined4 *)(plVar48[0x12] + (long)iVar11 * 0x18);
                *(int *)(plVar48 + 0x13) = iVar11 + 1;
                *puVar21 = 0x88;
                puVar21[1] = iVar3;
                puVar21[2] = iVar47;
                puVar21[3] = iVar13;
                *(undefined8 *)(puVar21 + 4) = 0;
              }
              else {
                iVar11 = growOp3(plVar48,0x88,iVar3,iVar47,iVar13);
              }
              if (*(char *)(*plVar48 + 99) == '\0') {
                lVar39 = plVar48[0x12] + (long)iVar11 * 0x18;
                *(undefined1 *)(lVar39 + 1) = 0xfd;
                *(undefined4 *)(lVar39 + 0x10) = 1;
              }
              iVar40 = iVar40 + -1;
              plVar42 = plVar42 + 3;
            } while (1 < iVar40);
          }
          if (iVar13 != 0) {
            bVar43 = *(byte *)((long)param_1 + 0x1f);
            if (bVar43 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar43 + 1;
              *(int *)((long)param_1 + (ulong)bVar43 * 4 + 200) = iVar13;
            }
          }
          if (iVar47 != 0) {
            bVar43 = *(byte *)((long)param_1 + 0x1f);
            if (bVar43 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar43 + 1;
              *(int *)((long)param_1 + (ulong)bVar43 * 4 + 200) = iVar47;
            }
          }
        }
      }
      else {
        puVar32 = *(uint **)(piVar26 + 8);
        pcVar27 = "CORRELATED ";
        if (iVar12 != 0) {
          pcVar27 = "";
        }
        sqlite3VdbeExplain(param_1,1,"%sLIST SUBQUERY %d",pcVar27,piVar26[4]);
        if (*puVar32 == uVar46) {
          local_78 = (undefined8 *)0x0;
          local_90[0] = 0xb;
          local_88 = (code *)0x0;
          local_80 = (code *)((ulong)local_80 & 0xffffffff00000000);
          local_8c = iVar3;
          local_78 = (undefined8 *)exprINAffinity(param_1,param_2);
          piVar26[2] = 0;
          lVar16 = sqlite3SelectDup(*param_1,piVar26,0);
          lVar39 = *param_1;
          if (*(char *)(lVar39 + 99) == '\0') {
            iVar13 = sqlite3Select(param_1,lVar16,local_90);
            lVar39 = *param_1;
            bVar9 = iVar13 == 0;
          }
          else {
            bVar9 = false;
          }
          if (lVar16 != 0) {
            clearSelect(lVar39,lVar16,1);
            lVar39 = *param_1;
          }
          puVar45 = local_78;
          if (local_78 != (undefined8 *)0x0) {
            if (lVar39 == 0) {
LAB_010a7ef0:
              if (sqlite3Config != 0) {
                iVar13 = (*DAT_01118580)(local_78);
                sqlite3Stat = sqlite3Stat - iVar13;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar45);
            }
            else if (*(long *)(lVar39 + 0x2f8) == 0) {
              if (*(undefined8 **)(lVar39 + 0x1e8) <= local_78) goto LAB_010a7ef0;
              if (local_78 < *(undefined8 **)(lVar39 + 0x1d8)) {
                if (local_78 < *(undefined8 **)(lVar39 + 0x1e0)) goto LAB_010a7ef0;
                *local_78 = *(undefined8 *)(lVar39 + 0x1c0);
                *(undefined8 **)(lVar39 + 0x1c0) = local_78;
              }
              else {
                *local_78 = *(undefined8 *)(lVar39 + 0x1d0);
                *(undefined8 **)(lVar39 + 0x1d0) = local_78;
              }
            }
            else {
              measureAllocationSize(lVar39,local_78);
            }
          }
          if (!bVar9) {
            sqlite3KeyInfoUnref(piVar15);
            goto LAB_010a8200;
          }
          if (0 < (int)uVar46) {
            uVar25 = (ulong)uVar46;
            lVar39 = 8;
            plVar42 = (long *)(piVar15 + 8);
            do {
              cVar5 = *pcVar22;
              cVar24 = cVar5;
              if (cVar5 == -0x51) {
                cVar24 = pcVar22[2];
              }
              pcVar27 = pcVar22;
              pcVar19 = pcVar22;
              if (cVar24 == -0x50) {
LAB_010a7fb4:
                if (1 < **(int **)(pcVar27 + 0x20)) {
                  if ((cVar5 == -0x77) || (pcVar27 = pcVar22, pcVar22[2] == -0x77)) {
                    pcVar27 = *(char **)(pcVar22 + 0x20);
                  }
                  pcVar19 = *(char **)(*(long *)(pcVar27 + 0x20) + lVar39);
                }
              }
              else if (cVar24 == -0x77) {
                pcVar27 = *(char **)(pcVar22 + 0x20);
                goto LAB_010a7fb4;
              }
              if (((pcVar19[5] & 1U) != 0) ||
                 (((pcVar19 = *(char **)((long)puVar32 + lVar39), pcVar19 != (char *)0x0 &&
                   ((pcVar19[5] & 1U) != 0)) || (lVar16 = sqlite3ExprCollSeq(param_1), lVar16 == 0))
                 )) {
                lVar16 = sqlite3ExprCollSeq(param_1,pcVar19);
              }
              uVar25 = uVar25 - 1;
              lVar39 = lVar39 + 0x18;
              *plVar42 = lVar16;
              plVar42 = plVar42 + 1;
            } while (uVar25 != 0);
          }
        }
      }
      if (piVar15 != (int *)0x0) {
        if (*(char *)(*plVar48 + 99) == '\0') {
          if (local_d8 < 0) {
            local_d8 = (int)plVar48[0x13] + -1;
          }
          lVar39 = plVar48[0x12] + (long)local_d8 * 0x18;
          if (*(char *)(lVar39 + 1) == '\0') {
            *(int **)(lVar39 + 0x10) = piVar15;
            *(undefined1 *)(lVar39 + 1) = 0xf7;
          }
          else {
            vdbeChangeP4Full(plVar48,lVar39,piVar15,0xfffffff7);
          }
        }
        else if ((*(long *)(*plVar48 + 0x2f8) == 0) &&
                (iVar13 = *piVar15, *piVar15 = iVar13 + -1, iVar13 + -1 == 0)) {
          lVar39 = *(long *)(piVar15 + 4);
          if (lVar39 == 0) {
LAB_010a80ec:
            if (sqlite3Config != 0) {
              iVar13 = (*DAT_01118580)(piVar15);
              sqlite3Stat = sqlite3Stat - iVar13;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(piVar15);
          }
          else if (*(long *)(lVar39 + 0x2f8) == 0) {
            if (*(int **)(lVar39 + 0x1e8) <= piVar15) goto LAB_010a80ec;
            if (piVar15 < *(int **)(lVar39 + 0x1d8)) {
              if (piVar15 < *(int **)(lVar39 + 0x1e0)) goto LAB_010a80ec;
              *(undefined8 *)piVar15 = *(undefined8 *)(lVar39 + 0x1c0);
              *(int **)(lVar39 + 0x1c0) = piVar15;
            }
            else {
              *(undefined8 *)piVar15 = *(undefined8 *)(lVar39 + 0x1d0);
              *(int **)(lVar39 + 0x1d0) = piVar15;
            }
          }
          else {
            measureAllocationSize(lVar39,piVar15);
          }
        }
      }
      if (iVar12 != 0) {
        iVar13 = (int)plVar48[0x13];
        if (*(char *)(*plVar48 + 99) == '\0') {
          iVar47 = iVar13 + -1;
          if (-1 < iVar12) {
            iVar47 = iVar12;
          }
          puVar28 = (undefined1 *)(plVar48[0x12] + (long)iVar47 * 0x18);
        }
        else {
          puVar28 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar28 + 8) = iVar13;
        uVar4 = *(undefined4 *)(param_2 + 0x44);
        if (iVar13 < *(int *)((long)plVar48 + 0x9c)) {
          puVar21 = (undefined4 *)(plVar48[0x12] + (long)iVar13 * 0x18);
          *(int *)(plVar48 + 0x13) = iVar13 + 1;
          *puVar21 = 0x42;
          puVar21[1] = uVar4;
          *(undefined8 *)(puVar21 + 2) = 0;
          *(undefined8 *)(puVar21 + 4) = 0;
        }
        else {
          growOp3(plVar48,0x42,uVar4,0,0);
        }
        iVar12 = (int)plVar48[0x13] + -1;
        if (*(char *)(*plVar48 + 99) == '\0') {
          iVar13 = iVar12;
          if (0 < *(int *)(param_2 + 0x40)) {
            iVar13 = *(int *)(param_2 + 0x40) + -1;
          }
          puVar28 = (undefined1 *)(plVar48[0x12] + (long)iVar13 * 0x18);
        }
        else {
          puVar28 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar28 + 4) = iVar12;
        *(undefined1 *)((long)param_1 + 0x1f) = 0;
        *(undefined4 *)(param_1 + 5) = 0;
      }
    }
LAB_010a8200:
    if (iVar14 != 0) {
      sqlite3SetHasNullFlag(plVar49,iVar3);
    }
    iVar12 = 2;
    *(int *)(param_1 + 0x17) = (int)lVar38;
  }
LAB_010a8220:
  if ((param_5 == 0) || (0xfffffffd < iVar12 - 5U)) goto LAB_010a82d0;
  pcVar22 = *(char **)(param_2 + 0x10);
  cVar5 = *pcVar22;
  if (cVar5 == -0x51) {
    cVar5 = pcVar22[2];
  }
  if (cVar5 == -0x50) {
LAB_010a8258:
    uVar46 = **(uint **)(pcVar22 + 0x20);
    if ((int)uVar46 < 1) goto LAB_010a82d0;
  }
  else {
    if (cVar5 == -0x77) {
      pcVar22 = *(char **)(pcVar22 + 0x20);
      goto LAB_010a8258;
    }
    uVar46 = 1;
  }
  uVar25 = (ulong)uVar46;
  if (uVar46 < 8) {
    uVar29 = 0;
  }
  else {
    uVar51 = 0x300000002;
    uVar41 = 0x100000000;
    uVar29 = uVar25 & 0x7ffffff8;
    puVar45 = (undefined8 *)(param_5 + 0x10);
    uVar33 = uVar25 & 0x7ffffff8;
    do {
      iVar14 = (int)((ulong)uVar41 >> 0x20);
      iVar12 = (int)((ulong)uVar51 >> 0x20);
      uVar33 = uVar33 - 8;
      puVar45[-1] = uVar51;
      puVar45[-2] = uVar41;
      puVar45[1] = CONCAT44(iVar12 + 4,(int)uVar51 + 4);
      *puVar45 = CONCAT44(iVar14 + 4,(int)uVar41 + 4);
      uVar41 = CONCAT44(iVar14 + 8,(int)uVar41 + 8);
      uVar51 = CONCAT44(iVar12 + 8,(int)uVar51 + 8);
      puVar45 = puVar45 + 4;
    } while (uVar33 != 0);
    if (uVar29 == uVar25) goto LAB_010a82d0;
  }
  do {
    *(int *)(param_5 + uVar29 * 4) = (int)uVar29;
    uVar29 = uVar29 + 1;
  } while (uVar25 != uVar29);
LAB_010a82d0:
  *param_6 = iVar3;
  return;
LAB_010a8720:
  uVar23 = uVar23 + 1;
  if (uVar23 == uVar25) goto LAB_010a85dc;
  goto LAB_010a872c;
}

