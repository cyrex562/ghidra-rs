
undefined4 selectExpander(long *param_1,long param_2)

{
  byte *pbVar1;
  byte bVar2;
  char cVar3;
  byte bVar4;
  ushort uVar5;
  undefined2 uVar6;
  long *plVar7;
  long lVar8;
  int *piVar9;
  int *piVar10;
  bool bVar11;
  undefined8 *puVar12;
  bool bVar13;
  byte bVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  undefined8 *puVar19;
  char *pcVar20;
  char *pcVar21;
  undefined8 uVar22;
  long lVar23;
  int *piVar24;
  long *plVar25;
  size_t sVar26;
  char *pcVar27;
  ulong uVar28;
  int *piVar29;
  ulong extraout_RDX;
  int *piVar30;
  long lVar31;
  int *piVar32;
  long lVar33;
  undefined4 uVar34;
  long lVar35;
  int iVar36;
  uint uVar37;
  undefined8 *puVar38;
  ulong uVar39;
  long in_FS_OFFSET;
  bool bVar40;
  int *local_f0;
  char *local_d8;
  uint local_b0;
  char *local_a0;
  int local_70;
  char *local_58;
  uint local_50;
  long local_40;
  
  uVar37 = *(uint *)(param_2 + 4);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar7 = (long *)*param_1;
  lVar8 = *plVar7;
  *(uint *)(param_2 + 4) = uVar37 | 0x40;
  if (*(char *)(lVar8 + 99) == '\0') {
    uVar34 = 1;
    if ((uVar37 & 0x40) != 0) goto LAB_0049289a;
    if (*(short *)((long)param_1 + 0x24) != 0) {
      iVar15 = *(int *)((long)plVar7 + 0x84) + 1;
      *(int *)((long)plVar7 + 0x84) = iVar15;
      *(int *)(param_2 + 0x10) = iVar15;
    }
    piVar9 = *(int **)(param_2 + 0x28);
    piVar10 = *(int **)(param_2 + 0x20);
    lVar23 = *(long *)(param_2 + 0x68);
    if ((plVar7[0x2f] == 0) || ((uVar37 & 0x200000) == 0)) {
      if (lVar23 != 0) goto LAB_00492732;
    }
    else {
      if (lVar23 == 0) {
        lVar23 = sqlite3DbMallocZero(lVar8,0x40);
        *(long *)(param_2 + 0x68) = lVar23;
        if (lVar23 == 0) goto LAB_00492894;
      }
      *(undefined4 *)(lVar23 + 4) = 1;
LAB_00492732:
      if ((int)plVar7[6] == 0) {
        *(long *)(lVar23 + 8) = plVar7[0x2f];
        plVar7[0x2f] = lVar23;
      }
    }
    sqlite3SrcListAssignCursors(plVar7,piVar9);
    if (0 < *piVar9) {
      iVar15 = 0;
      piVar30 = piVar9 + 2;
LAB_00492791:
      if (*(long *)(piVar30 + 8) != 0) goto LAB_00492780;
      lVar23 = *(long *)(piVar30 + 4);
      if (lVar23 == 0) {
        iVar16 = sqlite3WalkSelect(param_1,*(undefined8 *)(piVar30 + 10));
        if ((iVar16 == 0) && (iVar16 = sqlite3ExpandSubquery(plVar7,piVar30), iVar16 == 0)) {
LAB_00492875:
          bVar14 = *(byte *)((long)piVar30 + 0x3d);
          goto LAB_00492879;
        }
        goto LAB_00492894;
      }
      piVar29 = (int *)plVar7[0x2f];
      if ((((piVar29 != (int *)0x0) && ((int)plVar7[6] == 0)) && (*(long *)(piVar30 + 2) == 0)) &&
         ((*(byte *)((long)piVar30 + 0x3e) & 1) == 0)) {
        do {
          plVar25 = (long *)(piVar29 + 4);
          iVar16 = 0;
          if (0 < *piVar29) {
LAB_00492920:
            lVar31 = 0;
            do {
              bVar14 = *(byte *)(lVar23 + lVar31);
              bVar2 = *(byte *)(*plVar25 + lVar31);
              if (bVar14 == bVar2) {
                if (bVar14 == 0) {
                  lVar31 = (long)iVar16;
                  if (*(long *)(piVar29 + lVar31 * 0xc + 10) != 0) {
                    sqlite3ErrorMsg(plVar7,*(long *)(piVar29 + lVar31 * 0xc + 10),*plVar25);
                    goto LAB_00492894;
                  }
                  if ((*(byte *)((long)piVar30 + 0x3d) & 4) != 0) {
                    sqlite3ErrorMsg(plVar7,"\'%s\' is not a function",lVar23);
                    goto LAB_00492894;
                  }
                  lVar23 = *plVar7;
                  puVar19 = (undefined8 *)sqlite3DbMallocZero(lVar23,0x68);
                  if (puVar19 == (undefined8 *)0x0) goto LAB_00492894;
                  piVar24 = *(int **)(piVar29 + lVar31 * 0xc + 0xc);
                  if (piVar24 == (int *)0x0) {
                    piVar24 = (int *)sqlite3DbMallocZero(lVar23,0x14);
                    *(int **)(piVar29 + lVar31 * 0xc + 0xc) = piVar24;
                    if (piVar24 != (int *)0x0) {
                      if (*plVar7 == 0) {
                        plVar25 = (long *)sqlite3Malloc(0x18);
                      }
                      else {
                        plVar25 = (long *)sqlite3DbMallocRawNN(*plVar7,0x18);
                      }
                      if (plVar25 != (long *)0x0) {
                        *plVar25 = plVar7[0x30];
                        plVar7[0x30] = (long)plVar25;
                        plVar25[1] = (long)piVar24;
                        plVar25[2] = (long)sqlite3DbFree;
                        *(char *)((long)piVar24 + 0x12) = (char)piVar29[lVar31 * 0xc + 0xe];
                        goto LAB_004929ca;
                      }
                      sqlite3DbFree(*plVar7,piVar24);
                    }
                    sqlite3DbFreeNN(lVar23,puVar19);
                    goto LAB_00492894;
                  }
LAB_004929ca:
                  *(undefined8 **)(piVar30 + 8) = puVar19;
                  *(undefined4 *)((long)puVar19 + 0x2c) = 1;
                  uVar22 = sqlite3DbStrDup(lVar23,*(undefined8 *)(piVar29 + lVar31 * 0xc + 4));
                  *(uint *)(puVar19 + 6) = *(uint *)(puVar19 + 6) | 0x4200;
                  *(undefined2 *)((long)puVar19 + 0x3a) = 200;
                  *puVar19 = uVar22;
                  *(undefined2 *)((long)puVar19 + 0x34) = 0xffff;
                  pcVar20 = (char *)sqlite3SelectDup(lVar23,*(undefined8 *)
                                                             (piVar29 + lVar31 * 0xc + 8),0);
                  *(char **)(piVar30 + 10) = pcVar20;
                  if (*(char *)(lVar23 + 99) != '\0') goto LAB_00492894;
                  bVar14 = *(byte *)((long)piVar30 + 0x3d);
                  uVar37 = *(uint *)(pcVar20 + 4) | 0x4000000;
                  *(uint *)(pcVar20 + 4) = uVar37;
                  if ((bVar14 & 2) != 0) {
                    sqlite3ErrorMsg(plVar7,"no such index: \"%s\"",*(undefined8 *)(piVar30 + 0x18));
                    goto LAB_00492894;
                  }
                  *(int **)(piVar30 + 0x1a) = piVar24;
                  *(byte *)((long)piVar30 + 0x3d) = bVar14 | 0x80;
                  iVar16 = *piVar24;
                  *piVar24 = iVar16 + 1;
                  if ((1 < iVar16 + 1) && (*(char *)((long)piVar24 + 0x12) == '\x01')) {
                    *(undefined1 *)((long)piVar24 + 0x12) = 0;
                  }
                  cVar3 = *pcVar20;
                  bVar14 = cVar3 + 0x7b;
                  pcVar27 = pcVar20;
                  if (1 < bVar14) goto LAB_00492c0b;
                  iVar16 = -1;
                  goto LAB_00492ae9;
                }
              }
              else if (sqlite3UpperToLower[bVar14] != sqlite3UpperToLower[bVar2]) goto LAB_00492d50;
              lVar31 = lVar31 + 1;
            } while( true );
          }
LAB_00492d61:
        } while ((piVar29[1] == 0) && (piVar29 = *(int **)(piVar29 + 2), piVar29 != (int *)0x0));
      }
      puVar19 = (undefined8 *)sqlite3LocateTableItem(plVar7,0,piVar30);
      *(undefined8 **)(piVar30 + 8) = puVar19;
      if (puVar19 == (undefined8 *)0x0) goto LAB_00492894;
      if (0xfffe < *(uint *)((long)puVar19 + 0x2c)) {
        sqlite3ErrorMsg(plVar7,"too many references to \"%s\": max 65535",*puVar19);
        piVar30[8] = 0;
        piVar30[9] = 0;
        goto LAB_00492894;
      }
      *(uint *)((long)puVar19 + 0x2c) = *(uint *)((long)puVar19 + 0x2c) + 1;
      if (*(char *)((long)puVar19 + 0x3f) == '\x01') {
LAB_00492803:
        uVar5 = *(ushort *)((long)param_1 + 0x24);
        iVar16 = sqlite3ViewGetColumnNames(plVar7,puVar19);
        if (iVar16 == 0) {
          if (*(char *)((long)puVar19 + 0x3f) == '\x02') {
            if (((*(byte *)(lVar8 + 0x33) & 0x80) == 0) &&
               (puVar19[0xc] != *(long *)(*(long *)(lVar8 + 0x20) + 0x38))) {
              sqlite3ErrorMsg(plVar7,"access to view \"%s\" prohibited",*puVar19);
            }
            uVar22 = sqlite3SelectDup(lVar8,puVar19[8],0);
            *(undefined8 *)(piVar30 + 10) = uVar22;
          }
          else {
            if ((((*(char *)((long)puVar19 + 0x3f) == '\x01') &&
                 ((*(byte *)((long)piVar30 + 0x3d) & 0x40) != 0)) && (puVar19[10] != 0)) &&
               (*(byte *)(lVar8 + 0x30) >> 7 < *(byte *)(puVar19[10] + 0x1d))) {
              sqlite3ErrorMsg(plVar7,"unsafe use of virtual table \"%s\"",*puVar19);
            }
            uVar22 = *(undefined8 *)(piVar30 + 10);
          }
          uVar6 = *(undefined2 *)((long)puVar19 + 0x36);
          *(undefined2 *)((long)puVar19 + 0x36) = 0xffff;
          *(undefined2 *)((long)param_1 + 0x24) = 1;
          sqlite3WalkSelect(param_1,uVar22);
          *(ushort *)((long)param_1 + 0x24) = uVar5 & 0xff;
          *(undefined2 *)((long)puVar19 + 0x36) = uVar6;
          goto LAB_00492875;
        }
        goto LAB_00492894;
      }
      bVar14 = *(byte *)((long)piVar30 + 0x3d);
      if ((bVar14 & 4) != 0) {
        sqlite3ErrorMsg(plVar7,"\'%s\' is not a function",*(undefined8 *)(piVar30 + 4));
        goto LAB_00492894;
      }
      if (*(char *)((long)puVar19 + 0x3f) != '\0') goto LAB_00492803;
LAB_00492879:
      if (((bVar14 & 2) != 0) && (iVar16 = sqlite3IndexedByLookup(plVar7,piVar30), iVar16 != 0))
      goto LAB_00492894;
LAB_00492780:
      iVar15 = iVar15 + 1;
      piVar30 = piVar30 + 0x1c;
      if (*piVar9 <= iVar15) goto LAB_00492da0;
      goto LAB_00492791;
    }
LAB_00492da0:
    if (((int)plVar7[6] == 0) && (*(char *)(lVar8 + 99) == '\0')) {
      piVar30 = *(int **)(param_2 + 0x28);
      if (1 < *piVar30) {
        piVar29 = piVar30 + 2;
        iVar15 = 1;
        do {
          lVar23 = *(long *)(piVar29 + 0x24);
          if ((*(long *)(piVar29 + 8) != 0) && (lVar23 != 0)) {
            bVar14 = *(byte *)(piVar29 + 0x2b);
            uVar37 = (uint)((bVar14 & 0x20) >> 5);
            uVar28 = (ulong)uVar37;
            if ((bVar14 & 4) != 0) {
              if ((*(long *)(piVar29 + 0x2e) != 0) || (*(long *)(piVar29 + 0x30) != 0)) {
                sqlite3ErrorMsg(plVar7,"a NATURAL join may not have an ON or USING clause",0);
                goto LAB_00492894;
              }
              if (*(short *)(lVar23 + 0x36) < 1) goto LAB_00492fca;
              uVar39 = 0;
              do {
                puVar19 = (undefined8 *)(uVar39 * 0x10 + *(long *)(lVar23 + 8));
                if ((*(byte *)((long)puVar19 + 0xe) & 2) == 0) {
                  uVar22 = *puVar19;
                  iVar16 = 0;
                  plVar25 = (long *)(piVar30 + 10);
                  do {
                    lVar31 = *plVar25;
                    iVar36 = sqlite3ColumnIndex(lVar31,uVar22,uVar28);
                    if ((iVar36 != -1) &&
                       ((*(byte *)((long)iVar36 * 0x10 + *(long *)(lVar31 + 8) + 0xe) & 2) == 0)) {
                      uVar28 = param_2 + 0x30;
                      addWhereTerm(plVar7,piVar30,iVar16,iVar36,iVar15,uVar39 & 0xffffffff,uVar37);
                      break;
                    }
                    iVar16 = iVar16 + 1;
                    plVar25 = plVar25 + 0xe;
                    uVar28 = extraout_RDX;
                  } while (iVar15 != iVar16);
                }
                uVar39 = uVar39 + 1;
              } while ((int)uVar39 < (int)*(short *)(lVar23 + 0x36));
            }
            plVar25 = *(long **)(piVar29 + 0x30);
            if (*(long *)(piVar29 + 0x2e) != 0) {
              if (plVar25 != (long *)0x0) {
                sqlite3ErrorMsg(plVar7,"cannot have both ON and USING clauses in the same join");
                goto LAB_00492894;
              }
              if ((bVar14 & 0x20) != 0) {
                sqlite3SetJoinExpr(*(long *)(piVar29 + 0x2e),piVar29[0x2c]);
              }
              uVar22 = sqlite3ExprAnd(plVar7,*(undefined8 *)(param_2 + 0x30));
              plVar25 = *(long **)(piVar29 + 0x30);
              *(undefined8 *)(param_2 + 0x30) = uVar22;
              piVar29[0x2e] = 0;
              piVar29[0x2f] = 0;
            }
            if ((plVar25 != (long *)0x0) && (lVar31 = 0, 0 < (int)plVar25[1])) {
              do {
                uVar22 = *(undefined8 *)(lVar31 * 0x10 + *plVar25);
                iVar16 = sqlite3ColumnIndex(lVar23,uVar22);
                if (iVar16 == -1) {
LAB_00492f32:
                  sqlite3ErrorMsg(plVar7,
                                  "cannot join using column %s - column not present in both tables",
                                  uVar22);
                  goto LAB_00492894;
                }
                iVar36 = 0;
                piVar24 = piVar30 + 10;
                while (iVar17 = sqlite3ColumnIndex(*(undefined8 *)piVar24,uVar22), iVar17 == -1) {
                  iVar36 = iVar36 + 1;
                  piVar24 = piVar24 + 0x1c;
                  if (iVar15 == iVar36) goto LAB_00492f32;
                }
                lVar31 = lVar31 + 1;
                addWhereTerm(plVar7,piVar30,iVar36,iVar17,iVar15,iVar16,uVar37,param_2 + 0x30);
              } while ((int)lVar31 < (int)plVar25[1]);
            }
          }
LAB_00492fca:
          piVar29 = piVar29 + 0x1c;
          bVar11 = iVar15 < *piVar30 + -1;
          iVar15 = iVar15 + 1;
        } while (bVar11);
      }
      iVar15 = *piVar10;
      uVar34 = 0;
      if (0 < iVar15) {
        uVar37 = 0;
        piVar30 = piVar10 + 2;
        iVar16 = 0;
        piVar29 = piVar30;
        do {
          pcVar20 = *(char **)piVar29;
          if ((*pcVar20 == -0x4d) || ((*pcVar20 == -0x74 && (**(char **)(pcVar20 + 0x18) == -0x4d)))
             ) {
            if (iVar16 < iVar15) {
              local_70 = 0;
              local_f0 = (int *)0x0;
              local_b0 = *(uint *)(*plVar7 + 0x30) & 0x44;
              goto LAB_0049311d;
            }
            break;
          }
          iVar16 = iVar16 + 1;
          uVar37 = uVar37 | *(uint *)(pcVar20 + 4);
          piVar29 = piVar29 + 6;
        } while (iVar15 != iVar16);
        local_f0 = *(int **)(param_2 + 0x20);
        goto LAB_00493a41;
      }
      if ((*(int **)(param_2 + 0x20) == (int *)0x0) ||
         (**(int **)(param_2 + 0x20) <= *(int *)(lVar8 + 0x90))) goto LAB_0049289a;
      goto LAB_00493b0d;
    }
  }
  goto LAB_00492894;
LAB_00492ae9:
  do {
    piVar24 = *(int **)(pcVar27 + 0x28);
    iVar36 = *piVar24;
    if (0 < iVar36) {
      plVar25 = (long *)(piVar24 + 4);
      iVar17 = 0;
LAB_00492b30:
      do {
        if ((*plVar25 == 0) && (plVar25[1] != 0)) {
          lVar35 = 0;
          lVar23 = *(long *)(piVar29 + lVar31 * 0xc + 4);
          do {
            bVar2 = *(byte *)(plVar25[1] + lVar35);
            bVar4 = *(byte *)(lVar23 + lVar35);
            if (bVar2 == bVar4) {
              if (bVar2 == 0) goto code_r0x00492b84;
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[bVar4]) break;
            lVar35 = lVar35 + 1;
          } while( true );
        }
        iVar17 = iVar17 + 1;
        plVar25 = plVar25 + 0xe;
      } while (iVar17 != iVar36);
    }
LAB_00492bd9:
  } while (((pcVar27[5] & 0x20U) != 0) && (pcVar27 = *(char **)(pcVar27 + 0x50), cVar3 == *pcVar27))
  ;
  uVar37 = *(uint *)(pcVar20 + 4);
LAB_00492c0b:
  *(char **)(piVar29 + lVar31 * 0xc + 10) = "circular reference: %s";
  lVar23 = plVar7[0x2f];
  plVar7[0x2f] = (long)piVar29;
  if ((uVar37 & 0x2000) == 0) {
    iVar16 = sqlite3WalkSelect(param_1,pcVar20);
  }
  else {
    *(undefined8 *)(pcVar27 + 0x68) = *(undefined8 *)(pcVar20 + 0x68);
    iVar16 = sqlite3WalkSelect(param_1,pcVar27);
    pcVar27[0x68] = '\0';
    pcVar27[0x69] = '\0';
    pcVar27[0x6a] = '\0';
    pcVar27[0x6b] = '\0';
    pcVar27[0x6c] = '\0';
    pcVar27[0x6d] = '\0';
    pcVar27[0x6e] = '\0';
    pcVar27[0x6f] = '\0';
  }
  if (iVar16 != 0) {
    plVar7[0x2f] = lVar23;
    goto LAB_00492894;
  }
  plVar7[0x2f] = (long)piVar29;
  pcVar27 = pcVar20;
  do {
    pcVar21 = pcVar27;
    pcVar27 = *(char **)(pcVar21 + 0x50);
  } while (pcVar27 != (char *)0x0);
  piVar24 = *(int **)(pcVar21 + 0x20);
  piVar32 = *(int **)(piVar29 + lVar31 * 0xc + 6);
  if (piVar32 == (int *)0x0) {
    piVar32 = piVar24;
  }
  else if (piVar24 != (int *)0x0) {
    if (*piVar24 != *piVar32) {
      sqlite3ErrorMsg(plVar7,"table %s has %d values for %d columns",
                      *(undefined8 *)(piVar29 + lVar31 * 0xc + 4),*piVar24,*piVar32);
      plVar7[0x2f] = lVar23;
      goto LAB_00492894;
    }
  }
  sqlite3ColumnsFromExprList_isra_0(*plVar7,piVar32,(long)puVar19 + 0x36,puVar19 + 1);
  if (bVar14 < 2) {
    pcVar27 = "recursive reference in a subquery: %s";
    if ((pcVar20[5] & 0x20U) != 0) {
      pcVar27 = "multiple recursive references: %s";
    }
    *(char **)(piVar29 + lVar31 * 0xc + 10) = pcVar27;
    sqlite3WalkSelect(param_1,pcVar20);
  }
  (piVar29 + lVar31 * 0xc + 10)[0] = 0;
  (piVar29 + lVar31 * 0xc + 10)[1] = 0;
  plVar7[0x2f] = lVar23;
  bVar14 = *(byte *)((long)piVar30 + 0x3d);
  goto LAB_00492879;
code_r0x00492b84:
  plVar25[3] = (long)puVar19;
  *(int *)((long)puVar19 + 0x2c) = *(int *)((long)puVar19 + 0x2c) + 1;
  pbVar1 = (byte *)((long)piVar24 + (long)iVar17 * 0x70 + 0x45);
  *pbVar1 = *pbVar1 | 0x20;
  if ((*(uint *)(pcVar27 + 4) & 0x2000) != 0) {
    sqlite3ErrorMsg(plVar7,"multiple references to recursive table: %s",lVar23);
    goto LAB_00492894;
  }
  *(uint *)(pcVar27 + 4) = *(uint *)(pcVar27 + 4) | 0x2000;
  if (iVar16 < 0) {
    iVar16 = *(int *)((long)plVar7 + 0x34);
    *(int *)((long)plVar7 + 0x34) = iVar16 + 1;
  }
  iVar17 = iVar17 + 1;
  *(int *)(plVar25 + 7) = iVar16;
  plVar25 = plVar25 + 0xe;
  if (iVar17 == iVar36) goto LAB_00492bd9;
  goto LAB_00492b30;
LAB_00492d50:
  iVar16 = iVar16 + 1;
  plVar25 = plVar25 + 6;
  if (*piVar29 == iVar16) goto LAB_00492d61;
  goto LAB_00492920;
LAB_00493700:
  iVar16 = iVar16 + 1;
  plVar25 = plVar25 + 2;
  if (*(int *)(puVar38 + 1) == iVar16) goto LAB_00493718;
  goto LAB_00493370;
LAB_0049311d:
  do {
    pcVar20 = *(char **)piVar30;
    uVar37 = uVar37 | *(uint *)(pcVar20 + 4);
    if (*pcVar20 == -0x4d) {
      bVar40 = true;
      bVar11 = false;
      lVar23 = 0;
      if (*piVar9 < 1) {
LAB_00493aaa:
        sqlite3ErrorMsg(plVar7,"no tables specified");
      }
      else {
LAB_0049314b:
        bVar13 = false;
        iVar15 = 0;
        piVar29 = piVar9 + 2;
        do {
          pcVar20 = *(char **)(piVar29 + 6);
          puVar19 = *(undefined8 **)(piVar29 + 8);
          if (pcVar20 == (char *)0x0) {
            pcVar20 = (char *)*puVar19;
          }
          if (*(char *)(lVar8 + 99) != '\0') break;
          lVar31 = *(long *)(piVar29 + 10);
          if ((lVar31 == 0) || ((*(byte *)(lVar31 + 5) & 8) == 0)) {
            if (lVar23 != 0) {
              lVar31 = 0;
              do {
                bVar14 = *(byte *)(lVar23 + lVar31);
                if (bVar14 == pcVar20[lVar31]) {
                  if (bVar14 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar14] != sqlite3UpperToLower[(byte)pcVar20[lVar31]])
                goto LAB_004933f2;
                lVar31 = lVar31 + 1;
              } while( true );
            }
            lVar31 = puVar19[0xc];
            if (lVar31 == 0) {
              local_a0 = "*";
              lVar31 = 0;
            }
            else {
              puVar38 = *(undefined8 **)(lVar8 + 0x20);
              puVar12 = puVar38;
              if (lVar31 != puVar38[3]) {
                do {
                  puVar38 = puVar12 + 4;
                  plVar25 = puVar12 + 7;
                  puVar12 = puVar38;
                } while (lVar31 != *plVar25);
              }
              local_a0 = (char *)*puVar38;
              lVar31 = 0;
            }
          }
          else {
            local_a0 = (char *)0x0;
          }
          if (0 < *(short *)((long)puVar19 + 0x36)) {
            lVar35 = 0;
            do {
              puVar38 = (undefined8 *)(lVar35 * 0x10 + puVar19[1]);
              pcVar27 = (char *)*puVar38;
              if ((bool)(lVar31 != 0 & bVar11)) {
                if ((((*(byte *)(*(long *)(lVar31 + 0x20) + 0x19 + (long)(int)lVar35 * 0x18) & 3) ==
                      2) && (iVar16 = sqlite3MatchEName_part_0_isra_0
                                                (*(undefined8 *)
                                                  (*(long *)(lVar31 + 0x20) + 0x10 + lVar35 * 0x18),
                                                 0,lVar23,0), iVar16 != 0)) &&
                   (((*(byte *)(param_2 + 6) & 2) != 0 ||
                    ((*(byte *)((long)puVar38 + 0xe) & 2) == 0)))) goto LAB_00493924;
              }
              else if (((*(byte *)(param_2 + 6) & 2) != 0) ||
                      ((*(byte *)((long)puVar38 + 0xe) & 2) == 0)) {
                if ((bool)(iVar15 != 0 & bVar40)) {
                  if ((*(byte *)(piVar29 + 0xf) & 4) != 0) {
                    iVar16 = 0;
                    plVar25 = (long *)(piVar9 + 10);
                    do {
                      lVar33 = *plVar25;
                      iVar36 = sqlite3ColumnIndex();
                      if ((iVar36 != -1) &&
                         ((*(byte *)((long)iVar36 * 0x10 + *(long *)(lVar33 + 8) + 0xe) & 2) == 0))
                      {
                        bVar13 = true;
                        goto LAB_004933a9;
                      }
                      iVar16 = iVar16 + 1;
                      plVar25 = plVar25 + 0xe;
                    } while (iVar16 < iVar15);
                  }
                  puVar38 = *(undefined8 **)(piVar29 + 0x14);
                  if ((puVar38 != (undefined8 *)0x0) && (0 < *(int *)(puVar38 + 1))) {
                    plVar25 = (long *)*puVar38;
                    iVar16 = 0;
LAB_00493370:
                    lVar33 = 0;
                    do {
                      bVar14 = *(byte *)(*plVar25 + lVar33);
                      if (bVar14 == pcVar27[lVar33]) {
                        if (bVar14 == 0) goto LAB_004933a3;
                      }
                      else if (sqlite3UpperToLower[bVar14] !=
                               sqlite3UpperToLower[(byte)pcVar27[lVar33]]) goto LAB_00493700;
                      lVar33 = lVar33 + 1;
                    } while( true );
                  }
                }
LAB_00493924:
                uVar18 = 0;
                local_58 = pcVar27;
                if (pcVar27 != (char *)0x0) {
LAB_00493718:
                  local_58 = pcVar27;
                  sVar26 = strlen(pcVar27);
                  uVar18 = (uint)sVar26 & 0x3fffffff;
                }
                local_50 = uVar18;
                uVar22 = sqlite3ExprAlloc(lVar8,0x3b,&local_58);
                if (local_b0 == 4) {
LAB_00493762:
                  local_58 = pcVar20;
                  if (pcVar20 == (char *)0x0) {
                    local_50 = 0;
                  }
                  else {
                    sVar26 = strlen(pcVar20);
                    local_50 = (uint)sVar26 & 0x3fffffff;
                  }
                  uVar22 = sqlite3ExprAlloc(lVar8,0x3b,&local_58,0);
                  uVar22 = sqlite3PExpr(plVar7,0x8c,uVar22);
                  if (local_a0 != (char *)0x0) {
                    local_58 = local_a0;
                    sVar26 = strlen(local_a0);
                    local_50 = (uint)sVar26 & 0x3fffffff;
                    uVar22 = sqlite3ExprAlloc(lVar8,0x3b,&local_58,0);
                    uVar22 = sqlite3PExpr(plVar7,0x8c,uVar22);
                  }
                  local_d8 = (char *)0x0;
                  if (local_b0 == 4) {
                    pcVar27 = (char *)sqlite3MPrintf(lVar8,"%s.%s",pcVar20);
                    local_d8 = pcVar27;
                  }
                }
                else {
                  local_d8 = (char *)0x0;
                  if (1 < *piVar9) goto LAB_00493762;
                }
                local_f0 = (int *)sqlite3ExprListAppend(plVar7,local_f0,uVar22);
                if (pcVar27 == (char *)0x0) {
                  uVar18 = 0;
                }
                else {
                  sVar26 = strlen(pcVar27);
                  uVar18 = (uint)sVar26 & 0x3fffffff;
                }
                if (local_f0 != (int *)0x0) {
                  iVar16 = *local_f0;
                  uVar22 = sqlite3DbStrNDup(*plVar7,pcVar27,uVar18);
                  *(undefined8 *)(local_f0 + (long)(iVar16 + -1) * 6 + 4) = uVar22;
                  if (((*(byte *)(param_2 + 5) & 8) != 0) && (*(byte *)((long)plVar7 + 0x10c) < 2))
                  {
                    iVar16 = *local_f0;
                    if (*(long *)(local_f0 + (long)iVar16 * 6 + -2) != 0) {
                      sqlite3DbFreeNN(lVar8);
                    }
                    if (lVar31 == 0) {
                      uVar22 = sqlite3MPrintf(lVar8,"%s.%s.%s",local_a0,pcVar20,pcVar27);
                    }
                    else {
                      uVar22 = sqlite3DbStrDup(lVar8);
                    }
                    *(undefined8 *)(local_f0 + (long)iVar16 * 6 + -2) = uVar22;
                    lVar33 = (long)(iVar16 + -1) * 0x18;
                    *(byte *)((long)local_f0 + lVar33 + 0x19) =
                         *(byte *)((long)local_f0 + lVar33 + 0x19) & 0xfc | 2;
                  }
                }
                if (local_d8 != (char *)0x0) {
                  sqlite3DbFreeNN();
                }
LAB_004933a3:
                bVar13 = true;
              }
LAB_004933a9:
              lVar35 = lVar35 + 1;
            } while ((int)lVar35 < (int)*(short *)((long)puVar19 + 0x36));
          }
LAB_004933f2:
          iVar15 = iVar15 + 1;
          piVar29 = piVar29 + 0x1c;
        } while (iVar15 < *piVar9);
        if (!bVar13) goto LAB_0049341a;
      }
    }
    else if ((*pcVar20 == -0x74) && (**(char **)(pcVar20 + 0x18) == -0x4d)) {
      lVar23 = *(long *)(*(long *)(pcVar20 + 0x10) + 8);
      if (0 < *piVar9) {
        bVar40 = lVar23 == 0;
        bVar11 = !bVar40;
        goto LAB_0049314b;
      }
LAB_0049341a:
      if (lVar23 == 0) goto LAB_00493aaa;
      sqlite3ErrorMsg(plVar7,"no such table: %s",lVar23);
    }
    else {
      local_f0 = (int *)sqlite3ExprListAppend(plVar7,local_f0);
      if (local_f0 != (int *)0x0) {
        iVar15 = *local_f0 + -1;
        bVar14 = *(byte *)((long)local_f0 + (long)iVar15 * 0x18 + 0x19);
        *(undefined8 *)(local_f0 + (long)iVar15 * 6 + 4) = *(undefined8 *)(piVar30 + 2);
        *(byte *)((long)local_f0 + (long)iVar15 * 0x18 + 0x19) =
             bVar14 & 0xfc | *(byte *)((long)piVar30 + 0x11) & 3;
        piVar30[2] = 0;
        piVar30[3] = 0;
      }
      piVar30[0] = 0;
      piVar30[1] = 0;
    }
    local_70 = local_70 + 1;
    piVar30 = piVar30 + 6;
  } while (local_70 < *piVar10);
  exprListDeleteNN(lVar8,piVar10);
  *(int **)(param_2 + 0x20) = local_f0;
LAB_00493a41:
  if (local_f0 == (int *)0x0) goto LAB_0049289a;
  if (*local_f0 <= *(int *)(lVar8 + 0x90)) {
    if ((uVar37 & 0x200004) != 0) {
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000;
    }
    goto LAB_0049289a;
  }
LAB_00493b0d:
  sqlite3ErrorMsg(plVar7,"too many columns in result set");
LAB_00492894:
  uVar34 = 2;
LAB_0049289a:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar34;
}

