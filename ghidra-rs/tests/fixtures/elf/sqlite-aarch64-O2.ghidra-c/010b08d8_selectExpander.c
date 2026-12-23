
/* WARNING: Type propagation algorithm not settling */

undefined8 selectExpander(undefined8 *param_1,long param_2)

{
  uint *puVar1;
  int *piVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  char cVar6;
  undefined2 uVar7;
  short sVar8;
  ushort uVar9;
  int iVar10;
  int iVar11;
  undefined8 *puVar12;
  byte *pbVar13;
  usize uVar14;
  undefined8 *puVar15;
  undefined8 *puVar16;
  ____u8 puVar17;
  char *pcVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  bool bVar21;
  long lVar22;
  long lVar23;
  int *piVar24;
  char cVar25;
  long *plVar26;
  long lVar27;
  long lVar28;
  ulong uVar29;
  uint *puVar30;
  uint uVar31;
  ulong uVar32;
  long lVar33;
  byte *pbVar34;
  long lVar35;
  byte *pbVar36;
  long *plVar37;
  uint uVar38;
  uint *puVar39;
  c_char *pcVar40;
  uint *puVar41;
  long lVar42;
  c_char *pcVar43;
  long *plVar44;
  int *piVar45;
  byte *pbVar46;
  c_char *local_c0;
  c_char *local_88;
  int *local_80;
  
  plVar44 = (long *)*param_1;
  uVar38 = *(uint *)(param_2 + 4);
  lVar28 = *plVar44;
  *(uint *)(param_2 + 4) = uVar38 | 0x40;
  if (*(char *)(lVar28 + 99) != '\0') {
    return 2;
  }
  if ((uVar38 >> 6 & 1) != 0) {
    return 1;
  }
  if (*(short *)((long)param_1 + 0x24) != 0) {
    iVar11 = *(int *)((long)plVar44 + 0x84) + 1;
    *(int *)((long)plVar44 + 0x84) = iVar11;
    *(int *)(param_2 + 0x10) = iVar11;
  }
  puVar1 = *(uint **)(param_2 + 0x20);
  piVar2 = *(int **)(param_2 + 0x28);
  puVar12 = *(undefined8 **)(param_2 + 0x68);
  if ((plVar44[0x2f] == 0) || ((uVar38 >> 0x15 & 1) == 0)) {
    if (puVar12 != (undefined8 *)0x0) goto LAB_010b09b4;
  }
  else {
    if (puVar12 == (undefined8 *)0x0) {
      puVar12 = (undefined8 *)sqlite3DbMallocRawNN(lVar28,0x40);
      if (puVar12 == (undefined8 *)0x0) {
        *(undefined8 *)(param_2 + 0x68) = 0;
        return 2;
      }
      puVar12[1] = 0;
      *puVar12 = 0;
      puVar12[3] = 0;
      puVar12[2] = 0;
      puVar12[5] = 0;
      puVar12[4] = 0;
      puVar12[7] = 0;
      puVar12[6] = 0;
      *(undefined8 **)(param_2 + 0x68) = puVar12;
    }
    *(undefined4 *)((long)puVar12 + 4) = 1;
LAB_010b09b4:
    if ((int)plVar44[6] == 0) {
      lVar22 = plVar44[0x2f];
      plVar44[0x2f] = (long)puVar12;
      puVar12[1] = lVar22;
    }
  }
  sqlite3SrcListAssignCursors(plVar44,piVar2);
  if (0 < *piVar2) {
    iVar11 = 0;
    plVar37 = (long *)(piVar2 + 2);
LAB_010b0a1c:
    if (plVar37[4] == 0) {
      lVar22 = plVar37[2];
      if (lVar22 == 0) {
        iVar10 = sqlite3WalkSelect(param_1,plVar37[5]);
        if (iVar10 != 0) {
          return 2;
        }
        iVar10 = sqlite3ExpandSubquery(plVar44,plVar37);
        if (iVar10 != 0) {
          return 2;
        }
      }
      else {
        puVar41 = (uint *)plVar44[0x2f];
        if ((((puVar41 != (uint *)0x0) && ((int)plVar44[6] == 0)) && (plVar37[1] == 0)) &&
           ((*(ushort *)((long)plVar37 + 0x3d) >> 8 & 1) == 0)) {
          do {
            if (0 < (int)*puVar41) {
              uVar29 = 0;
LAB_010b0a60:
              lVar33 = 0;
              puVar39 = puVar41 + uVar29 * 0xc + 4;
              lVar23 = *(long *)puVar39;
              do {
                bVar5 = *(byte *)(lVar22 + lVar33);
                if (bVar5 == *(byte *)(lVar23 + lVar33)) {
                  if (bVar5 == 0) {
                    pcVar18 = *(char **)(puVar39 + 6);
                    if (pcVar18 != (char *)0x0) goto LAB_010b1088;
                    lVar23 = lVar22;
                    if ((*(ushort *)((long)plVar37 + 0x3d) >> 2 & 1) != 0) goto LAB_010b1068;
                    lVar22 = *plVar44;
                    puVar12 = (undefined8 *)sqlite3DbMallocZero(lVar22,0x68);
                    if (puVar12 == (undefined8 *)0x0) {
                      return 2;
                    }
                    piVar45 = *(int **)(puVar39 + 8);
                    if (piVar45 == (int *)0x0) {
                      piVar45 = (int *)sqlite3DbMallocZero(lVar22,0x14);
                      *(int **)(puVar39 + 8) = piVar45;
                      if ((piVar45 == (int *)0x0) ||
                         (lVar33 = sqlite3ParserAddCleanup(plVar44,sqlite3DbFree,piVar45),
                         lVar33 == 0)) {
                        sqlite3DbFree(lVar22,puVar12);
                        return 2;
                      }
                      *(char *)((long)piVar45 + 0x12) = (char)puVar39[10];
                    }
                    uVar19 = *(undefined8 *)puVar39;
                    plVar37[4] = (long)puVar12;
                    *(undefined4 *)((long)puVar12 + 0x2c) = 1;
                    uVar19 = sqlite3DbStrDup(lVar22,uVar19);
                    uVar20 = *(undefined8 *)(puVar39 + 4);
                    *(undefined2 *)((long)puVar12 + 0x34) = 0xffff;
                    *(undefined2 *)((long)puVar12 + 0x3a) = 200;
                    *puVar12 = uVar19;
                    *(uint *)(puVar12 + 6) = *(uint *)(puVar12 + 6) | 0x4200;
                    pbVar13 = (byte *)sqlite3SelectDup(lVar22,uVar20,0);
                    cVar25 = *(char *)(lVar22 + 99);
                    plVar37[5] = (long)pbVar13;
                    if (cVar25 != '\0') {
                      return 2;
                    }
                    *(uint *)(pbVar13 + 4) = *(uint *)(pbVar13 + 4) | 0x4000000;
                    if ((*(ushort *)((long)plVar37 + 0x3d) >> 1 & 1) != 0) {
                      lVar23 = plVar37[0xc];
                      pcVar18 = "no such index: \"%s\"";
                      goto LAB_010b1088;
                    }
                    plVar37[0xd] = (long)piVar45;
                    *(ushort *)((long)plVar37 + 0x3d) = *(ushort *)((long)plVar37 + 0x3d) | 0x80;
                    iVar10 = *piVar45;
                    *piVar45 = iVar10 + 1;
                    if ((0 < iVar10) && (*(char *)((long)piVar45 + 0x12) == '\x01')) {
                      *(undefined1 *)((long)piVar45 + 0x12) = 0;
                    }
                    bVar5 = *pbVar13;
                    pbVar46 = pbVar13;
                    if (1 < bVar5 - 0x85) goto LAB_010b0e98;
                    uVar38 = 0xffffffff;
                    goto LAB_010b0dc4;
                  }
                }
                else if (sqlite3UpperToLower[bVar5] !=
                         sqlite3UpperToLower[*(byte *)(lVar23 + lVar33)]) goto LAB_010b0aa0;
                lVar33 = lVar33 + 1;
              } while( true );
            }
LAB_010b0aac:
          } while ((puVar41[1] == 0) && (puVar41 = *(uint **)(puVar41 + 2), puVar41 != (uint *)0x0))
          ;
        }
        if (*plVar37 == 0) {
          plVar26 = plVar37 + 1;
        }
        else {
          lVar33 = -0x100000000;
          plVar26 = (long *)(*(long *)(*plVar44 + 0x20) + 0x18);
          do {
            lVar23 = *plVar26;
            lVar33 = lVar33 + 0x100000000;
            plVar26 = plVar26 + 4;
          } while (lVar23 != *plVar37);
          plVar26 = (long *)(*(long *)(*plVar44 + 0x20) + (lVar33 >> 0x1b));
        }
        puVar12 = (undefined8 *)sqlite3LocateTable(plVar44,0,lVar22,*plVar26);
        plVar37[4] = (long)puVar12;
        if (puVar12 == (undefined8 *)0x0) {
          return 2;
        }
        if (0xfffe < *(uint *)((long)puVar12 + 0x2c)) {
          sqlite3ErrorMsg(plVar44,"too many references to \"%s\": max 65535",*puVar12);
          plVar37[4] = 0;
          return 2;
        }
        *(uint *)((long)puVar12 + 0x2c) = *(uint *)((long)puVar12 + 0x2c) + 1;
        if (*(char *)((long)puVar12 + 0x3f) != '\x01') {
          if ((*(ushort *)((long)plVar37 + 0x3d) >> 2 & 1) != 0) {
            lVar23 = plVar37[2];
LAB_010b1068:
            pcVar18 = "\'%s\' is not a function";
LAB_010b1088:
            sqlite3ErrorMsg(plVar44,pcVar18,lVar23);
            return 2;
          }
          if (*(char *)((long)puVar12 + 0x3f) == '\0') goto LAB_010b0c3c;
        }
        bVar5 = *(byte *)((long)param_1 + 0x24);
        iVar10 = sqlite3ViewGetColumnNames(plVar44,puVar12);
        if (iVar10 != 0) {
          return 2;
        }
        if (*(char *)((long)puVar12 + 0x3f) == '\x01') {
          if ((((*(ushort *)((long)plVar37 + 0x3d) >> 6 & 1) != 0) && (puVar12[10] != 0)) &&
             ((*(uint *)(lVar28 + 0x30) >> 7 & 1) < (uint)*(byte *)(puVar12[10] + 0x1d))) {
            sqlite3ErrorMsg(plVar44,"unsafe use of virtual table \"%s\"",*puVar12);
          }
        }
        else if (*(char *)((long)puVar12 + 0x3f) == '\x02') {
          if ((-1 < *(char *)(lVar28 + 0x33)) &&
             (puVar12[0xc] != *(long *)(*(long *)(lVar28 + 0x20) + 0x38))) {
            sqlite3ErrorMsg(plVar44,"access to view \"%s\" prohibited",*puVar12);
          }
          lVar22 = sqlite3SelectDup(lVar28,puVar12[8],0);
          plVar37[5] = lVar22;
        }
        lVar22 = plVar37[5];
        uVar7 = *(undefined2 *)((long)puVar12 + 0x36);
        *(undefined2 *)((long)puVar12 + 0x36) = 0xffff;
        *(undefined2 *)((long)param_1 + 0x24) = 1;
        sqlite3WalkSelect(param_1,lVar22);
        *(ushort *)((long)param_1 + 0x24) = (ushort)bVar5;
        *(undefined2 *)((long)puVar12 + 0x36) = uVar7;
      }
LAB_010b0c3c:
      uVar9 = *(ushort *)((long)plVar37 + 0x3d);
      goto joined_r0x010b0f90;
    }
    goto LAB_010b0a04;
  }
LAB_010b0f98:
  if ((int)plVar44[6] != 0) {
    return 2;
  }
  if (*(char *)(lVar28 + 99) != '\0') {
    return 2;
  }
  iVar11 = sqliteProcessJoin(plVar44,param_2);
  if (iVar11 != 0) {
    return 2;
  }
  uVar29 = (ulong)*puVar1;
  if ((int)*puVar1 < 1) {
    local_80 = *(int **)(param_2 + 0x20);
    uVar38 = 0;
  }
  else {
    uVar38 = 0;
    lVar22 = 8;
    do {
      pcVar18 = *(char **)((long)puVar1 + lVar22);
      cVar25 = *pcVar18;
      if (cVar25 == -0x74) {
        cVar25 = **(char **)(pcVar18 + 0x18);
      }
      if (cVar25 == -0x4d) {
        lVar22 = 0;
        local_80 = (int *)0x0;
        uVar29 = *(ulong *)(*plVar44 + 0x30) & 0x44;
        goto LAB_010b1138;
      }
      uVar29 = uVar29 - 1;
      lVar22 = lVar22 + 0x18;
      uVar38 = *(uint *)(pcVar18 + 4) | uVar38;
    } while (uVar29 != 0);
    local_80 = *(int **)(param_2 + 0x20);
  }
LAB_010b1aa8:
  if (local_80 != (int *)0x0) {
    if (*(int *)(lVar28 + 0x90) < *local_80) {
      sqlite3ErrorMsg(plVar44,"too many columns in result set");
      return 2;
    }
    if ((uVar38 & 0x200004) != 0) {
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000;
      return 0;
    }
  }
  return 0;
LAB_010b0dc4:
  do {
    puVar30 = *(uint **)(pbVar46 + 0x28);
    uVar3 = *puVar30;
    if (0 < (int)uVar3) {
      uVar29 = 0;
LAB_010b0dec:
      if ((*(long *)(puVar30 + uVar29 * 0x1c + 4) == 0) &&
         (pbVar34 = *(byte **)(puVar30 + uVar29 * 0x1c + 6), pbVar34 != (byte *)0x0)) {
        pbVar36 = *(byte **)puVar39;
        do {
          bVar4 = *pbVar34;
          if (bVar4 == *pbVar36) {
            if (bVar4 == 0) goto code_r0x010b0e38;
          }
          else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar36]) break;
          pbVar34 = pbVar34 + 1;
          pbVar36 = pbVar36 + 1;
        } while( true );
      }
      goto LAB_010b0de0;
    }
LAB_010b0e7c:
  } while (((pbVar46[5] >> 5 & 1) != 0) &&
          (pbVar46 = *(byte **)(pbVar46 + 0x50), *pbVar46 == *pbVar13));
LAB_010b0e98:
  *(char **)(puVar39 + 6) = "circular reference: %s";
  lVar22 = plVar44[0x2f];
  plVar44[0x2f] = (long)puVar41;
  if ((pbVar13[5] >> 5 & 1) == 0) {
    iVar10 = sqlite3WalkSelect(param_1,pbVar13);
  }
  else {
    *(undefined8 *)(pbVar46 + 0x68) = *(undefined8 *)(pbVar13 + 0x68);
    iVar10 = sqlite3WalkSelect(param_1,pbVar46);
    pbVar46[0x68] = 0;
    pbVar46[0x69] = 0;
    pbVar46[0x6a] = 0;
    pbVar46[0x6b] = 0;
    pbVar46[0x6c] = 0;
    pbVar46[0x6d] = 0;
    pbVar46[0x6e] = 0;
    pbVar46[0x6f] = 0;
  }
  if (iVar10 != 0) {
    plVar44[0x2f] = lVar22;
    return 2;
  }
  plVar44[0x2f] = (long)puVar41;
  pbVar46 = pbVar13;
  do {
    pbVar34 = pbVar46;
    pbVar46 = *(byte **)(pbVar34 + 0x50);
  } while (pbVar46 != (byte *)0x0);
  piVar45 = *(int **)(puVar39 + 2);
  piVar24 = *(int **)(pbVar34 + 0x20);
  if (piVar45 == (int *)0x0) {
    piVar45 = piVar24;
  }
  else if ((piVar24 != (int *)0x0) && (*piVar24 != *piVar45)) {
    sqlite3ErrorMsg(plVar44,"table %s has %d values for %d columns",*(undefined8 *)puVar39);
    plVar44[0x2f] = lVar22;
    return 2;
  }
  sqlite3ColumnsFromExprList(plVar44,piVar45,(long)puVar12 + 0x36,puVar12 + 1);
  if (bVar5 - 0x85 < 2) {
    pcVar18 = "recursive reference in a subquery: %s";
    if ((*(uint *)(pbVar13 + 4) & 0x2000) != 0) {
      pcVar18 = "multiple recursive references: %s";
    }
    *(char **)(puVar39 + 6) = pcVar18;
    sqlite3WalkSelect(param_1,pbVar13);
  }
  puVar39[6] = 0;
  puVar39[7] = 0;
  plVar44[0x2f] = lVar22;
  uVar9 = *(ushort *)((long)plVar37 + 0x3d);
joined_r0x010b0f90:
  if ((uVar9 >> 1 & 1) != 0) {
    puVar12 = *(undefined8 **)(plVar37[4] + 0x10);
joined_r0x010b0c50:
    if (puVar12 == (undefined8 *)0x0) {
      sqlite3ErrorMsg(plVar44,"no such index: %s",(byte *)plVar37[0xc],0);
      *(undefined1 *)((long)plVar44 + 0x1d) = 1;
      return 2;
    }
    pbVar13 = (byte *)*puVar12;
    pbVar46 = (byte *)plVar37[0xc];
    do {
      bVar5 = *pbVar13;
      if (bVar5 == *pbVar46) {
        if (bVar5 == 0) {
          plVar37[0xd] = (long)puVar12;
          break;
        }
      }
      else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar46]) goto LAB_010b0c90;
      pbVar13 = pbVar13 + 1;
      pbVar46 = pbVar46 + 1;
    } while( true );
  }
LAB_010b0a04:
  iVar11 = iVar11 + 1;
  plVar37 = plVar37 + 0xe;
  if (*piVar2 <= iVar11) goto LAB_010b0f98;
  goto LAB_010b0a1c;
code_r0x010b0e38:
  iVar10 = *(int *)((long)puVar12 + 0x2c);
  *(undefined8 **)(puVar30 + uVar29 * 0x1c + 10) = puVar12;
  *(int *)((long)puVar12 + 0x2c) = iVar10 + 1;
  *(ushort *)((long)puVar30 + uVar29 * 0x70 + 0x45) =
       *(ushort *)((long)puVar30 + uVar29 * 0x70 + 0x45) | 0x20;
  if ((*(uint *)(pbVar46 + 4) >> 0xd & 1) != 0) {
    lVar23 = *(long *)puVar39;
    pcVar18 = "multiple references to recursive table: %s";
    goto LAB_010b1088;
  }
  *(uint *)(pbVar46 + 4) = *(uint *)(pbVar46 + 4) | 0x2000;
  if ((int)uVar38 < 0) {
    uVar38 = *(uint *)((long)plVar44 + 0x34);
    *(uint *)((long)plVar44 + 0x34) = uVar38 + 1;
  }
  puVar30[uVar29 * 0x1c + 0x12] = uVar38;
LAB_010b0de0:
  uVar29 = uVar29 + 1;
  if (uVar29 == uVar3) goto LAB_010b0e7c;
  goto LAB_010b0dec;
LAB_010b0aa0:
  uVar29 = uVar29 + 1;
  if (uVar29 == *puVar41) goto LAB_010b0aac;
  goto LAB_010b0a60;
LAB_010b0c90:
  puVar12 = (undefined8 *)puVar12[5];
  goto joined_r0x010b0c50;
LAB_010b1a2c:
  if (!bVar21) {
LAB_010b1a40:
    if (pbVar13 == (byte *)0x0) {
      sqlite3ErrorMsg(plVar44,"no tables specified");
    }
    else {
      sqlite3ErrorMsg(plVar44,"no such table: %s",pbVar13);
    }
  }
  while( true ) {
    lVar22 = lVar22 + 1;
    uVar38 = uVar3 | uVar38;
    if ((int)*puVar1 <= lVar22) break;
LAB_010b1138:
    puVar41 = puVar1 + lVar22 * 6 + 2;
    pcVar18 = *(char **)puVar41;
    uVar3 = *(uint *)(pcVar18 + 4);
    if (*pcVar18 == -0x4d) {
      pbVar13 = (byte *)0x0;
LAB_010b11b0:
      iVar11 = *piVar2;
      if (0 < iVar11) {
        lVar33 = 0;
        bVar21 = false;
        plVar37 = (long *)(piVar2 + 2);
LAB_010b11e8:
        local_88 = (c_char *)plVar37[3];
        puVar12 = (undefined8 *)plVar37[4];
        if (local_88 == (c_char *)0x0) {
          local_88 = (c_char *)*puVar12;
        }
        if (*(char *)(lVar28 + 99) == '\0') {
          lVar23 = plVar37[5];
          if ((lVar23 == 0) || ((*(byte *)(lVar23 + 5) >> 3 & 1) == 0)) {
            if (pbVar13 != (byte *)0x0) {
              pbVar34 = local_88;
              pbVar46 = pbVar13;
              do {
                bVar5 = *pbVar46;
                if (bVar5 == *pbVar34) {
                  if (bVar5 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar34])
                goto LAB_010b11d8;
                pbVar46 = pbVar46 + 1;
                pbVar34 = pbVar34 + 1;
              } while( true );
            }
            if (puVar12[0xc] == 0) {
              local_c0 = &DAT_01005109;
            }
            else {
              uVar32 = 0xffffffffffffffff;
              plVar26 = (long *)(*(long *)(lVar28 + 0x20) + 0x18);
              do {
                lVar23 = *plVar26;
                uVar32 = uVar32 + 1;
                plVar26 = plVar26 + 4;
              } while (lVar23 != puVar12[0xc]);
              local_c0 = *(c_char **)(*(long *)(lVar28 + 0x20) + (uVar32 & 0xffffffff) * 0x20);
            }
            lVar23 = 0;
          }
          else {
            local_c0 = (c_char *)0x0;
          }
          if (0 < *(short *)((long)puVar12 + 0x36)) {
            lVar42 = 0;
LAB_010b1304:
            puVar15 = (undefined8 *)(puVar12[1] + lVar42 * 0x10);
            pcVar40 = (c_char *)*puVar15;
            if (lVar23 == 0 || pbVar13 == (byte *)0x0) {
LAB_010b13d8:
              if (((*(byte *)(param_2 + 6) >> 1 & 1) != 0) ||
                 ((*(ushort *)((long)puVar15 + 0xe) >> 1 & 1) == 0)) {
                if (pbVar13 == (byte *)0x0 && lVar33 != 0) {
                  if ((*(byte *)((long)plVar37 + 0x3c) >> 2 & 1) != 0) {
                    lVar27 = 0;
                    do {
                      if ((pcVar40 == (c_char *)0x0) || (bVar5 = *pcVar40, bVar5 == 0)) {
                        cVar25 = '\0';
                      }
                      else {
                        cVar25 = '\0';
                        pbVar46 = pcVar40;
                        do {
                          pbVar46 = pbVar46 + 1;
                          uVar32 = (ulong)bVar5;
                          bVar5 = *pbVar46;
                          cVar25 = sqlite3UpperToLower[uVar32] + cVar25;
                        } while (bVar5 != 0);
                      }
                      sVar8 = *(short *)(*(long *)(piVar2 + lVar27 * 0x1c + 10) + 0x36);
                      if (0 < sVar8) {
                        puVar16 = *(undefined8 **)(*(long *)(piVar2 + lVar27 * 0x1c + 10) + 8);
                        uVar31 = 0;
                        puVar15 = puVar16;
                        do {
                          if (*(char *)((long)puVar15 + 0xb) == cVar25) {
                            pbVar46 = (byte *)*puVar15;
                            pbVar34 = pcVar40;
                            do {
                              bVar5 = *pbVar46;
                              if (bVar5 == *pbVar34) {
                                if (bVar5 == 0) {
                                  if ((*(ushort *)((long)puVar16 + (ulong)uVar31 * 0x10 + 0xe) >> 1
                                      & 1) != 0) goto LAB_010b1514;
                                  goto LAB_010b15d0;
                                }
                              }
                              else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar34])
                              break;
                              pbVar46 = pbVar46 + 1;
                              pbVar34 = pbVar34 + 1;
                            } while( true );
                          }
                          uVar31 = uVar31 + 1;
                          puVar15 = puVar15 + 2;
                        } while (uVar31 != (int)sVar8);
                      }
LAB_010b1514:
                      lVar27 = lVar27 + 1;
                    } while (lVar27 != lVar33);
                  }
                  plVar26 = (long *)plVar37[10];
                  if ((plVar26 != (long *)0x0) && (0 < (int)*(uint *)(plVar26 + 1))) {
                    uVar32 = 0;
LAB_010b141c:
                    pbVar46 = *(byte **)(*plVar26 + uVar32 * 0x10);
                    pbVar34 = pcVar40;
                    do {
                      bVar5 = *pbVar46;
                      if (bVar5 == *pbVar34) {
                        if (bVar5 == 0) goto LAB_010b15d0;
                      }
                      else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar34])
                      goto LAB_010b145c;
                      pbVar46 = pbVar46 + 1;
                      pbVar34 = pbVar34 + 1;
                    } while( true );
                  }
                }
LAB_010b1468:
                if (pcVar40 == (c_char *)0x0) {
                  uVar14 = 0;
                }
                else {
                  uVar14 = strlen(pcVar40);
                  uVar14 = uVar14 & 0x3fffffff;
                }
                puVar15 = (undefined8 *)sqlite3DbMallocRawNN(lVar28,uVar14 + 0x49);
                if (puVar15 != (undefined8 *)0x0) {
                  puVar15[8] = 0;
                  puVar15[1] = 0;
                  *puVar15 = 0;
                  puVar15[3] = 0;
                  puVar15[2] = 0;
                  *(undefined1 *)puVar15 = 0x3b;
                  puVar15[5] = 0;
                  puVar15[4] = 0;
                  puVar15[7] = 0;
                  puVar15[6] = 0;
                  *(undefined2 *)((long)puVar15 + 0x32) = 0xffff;
                  puVar15[1] = puVar15 + 9;
                  if (uVar14 != 0) {
                    memcpyFast((____u8)(puVar15 + 9),pcVar40,uVar14);
                  }
                  *(undefined1 *)((long)(puVar15 + 9) + uVar14) = 0;
                  *(undefined4 *)(puVar15 + 5) = 1;
                }
                if ((uVar29 == 4) || (1 < *piVar2)) {
                  if (local_88 == (c_char *)0x0) {
                    uVar14 = 0;
                  }
                  else {
                    uVar14 = strlen(local_88);
                    uVar14 = uVar14 & 0x3fffffff;
                  }
                  puVar16 = (undefined8 *)sqlite3DbMallocRawNN(lVar28,uVar14 + 0x49);
                  if (puVar16 != (undefined8 *)0x0) {
                    puVar16[8] = 0;
                    puVar16[1] = 0;
                    *puVar16 = 0;
                    puVar16[3] = 0;
                    puVar16[2] = 0;
                    *(undefined1 *)puVar16 = 0x3b;
                    puVar16[5] = 0;
                    puVar16[4] = 0;
                    puVar16[7] = 0;
                    puVar16[6] = 0;
                    *(undefined2 *)((long)puVar16 + 0x32) = 0xffff;
                    puVar16[1] = puVar16 + 9;
                    if (uVar14 != 0) {
                      memcpyFast((____u8)(puVar16 + 9),local_88,uVar14);
                    }
                    *(undefined1 *)((long)(puVar16 + 9) + uVar14) = 0;
                    *(undefined4 *)(puVar16 + 5) = 1;
                  }
                  puVar15 = (undefined8 *)sqlite3PExpr(plVar44,0x8c,puVar16,puVar15);
                  if (local_c0 != (c_char *)0x0) {
                    uVar14 = strlen(local_c0);
                    uVar32 = uVar14 & 0x3fffffff;
                    puVar16 = (undefined8 *)sqlite3DbMallocRawNN(lVar28,uVar32 + 0x49);
                    if (puVar16 != (undefined8 *)0x0) {
                      puVar16[8] = 0;
                      puVar16[1] = 0;
                      *puVar16 = 0;
                      puVar16[3] = 0;
                      puVar16[2] = 0;
                      *(undefined1 *)puVar16 = 0x3b;
                      puVar16[5] = 0;
                      puVar16[4] = 0;
                      puVar16[7] = 0;
                      puVar16[6] = 0;
                      *(undefined2 *)((long)puVar16 + 0x32) = 0xffff;
                      puVar16[1] = puVar16 + 9;
                      if (uVar32 != 0) {
                        memcpyFast((____u8)(puVar16 + 9),local_c0,uVar32);
                      }
                      *(undefined1 *)((long)(puVar16 + 9) + uVar32) = 0;
                      *(undefined4 *)(puVar16 + 5) = 1;
                    }
                    puVar15 = (undefined8 *)sqlite3PExpr(plVar44,0x8c,puVar16,puVar15);
                  }
                  if (uVar29 != 4) goto joined_r0x010b1728;
                  pcVar40 = (c_char *)sqlite3MPrintf(lVar28,"%s.%s",local_88,pcVar40);
                  pcVar43 = pcVar40;
                  if (local_80 == (int *)0x0) goto LAB_010b1710;
LAB_010b172c:
                  iVar11 = *local_80;
                  if (iVar11 < local_80[1]) {
                    *local_80 = iVar11 + 1;
                    (local_80 + (long)iVar11 * 6 + 4)[0] = 0;
                    (local_80 + (long)iVar11 * 6 + 4)[1] = 0;
                    (local_80 + (long)iVar11 * 6 + 6)[0] = 0;
                    (local_80 + (long)iVar11 * 6 + 6)[1] = 0;
                    *(undefined8 **)(local_80 + (long)iVar11 * 6 + 2) = puVar15;
                  }
                  else {
                    local_80 = (int *)sqlite3ExprListAppendGrow(*plVar44,local_80,puVar15);
                  }
                }
                else {
joined_r0x010b1728:
                  pcVar43 = (c_char *)0x0;
                  if (local_80 != (int *)0x0) goto LAB_010b172c;
LAB_010b1710:
                  local_80 = (int *)sqlite3ExprListAppendNew(*plVar44,puVar15);
                }
                if (pcVar40 == (c_char *)0x0) {
                  if (local_80 != (int *)0x0) {
                    iVar11 = *local_80;
                    puVar17 = (____u8)0x0;
                    goto LAB_010b17dc;
                  }
                }
                else if (local_80 != (int *)0x0) {
                  uVar14 = strlen(pcVar40);
                  uVar32 = uVar14 & 0x3fffffff;
                  iVar11 = *local_80;
                  puVar17 = (____u8)sqlite3DbMallocRawNN(*plVar44,uVar32 + 1);
                  if (puVar17 != (____u8)0x0) {
                    memcpyFast(puVar17,pcVar40,uVar32);
                    puVar17[uVar32] = 0;
                  }
LAB_010b17dc:
                  *(____u8 *)(local_80 + (long)iVar11 * 6 + -2) = puVar17;
                  if (((*(byte *)(param_2 + 5) >> 3 & 1) != 0) &&
                     (*(byte *)((long)plVar44 + 0x10c) < 2)) {
                    iVar11 = *local_80;
                    puVar15 = *(undefined8 **)(local_80 + (long)iVar11 * 6 + -2);
                    if (puVar15 != (undefined8 *)0x0) {
                      if (lVar28 == 0) {
LAB_010b1868:
                        if (sqlite3Config != 0) {
                          iVar10 = (*DAT_01118580)(puVar15);
                          sqlite3Stat = sqlite3Stat - iVar10;
                          DAT_0111a540 = DAT_0111a540 + -1;
                        }
                        (*DAT_01118570)(puVar15);
                      }
                      else if (*(long *)(lVar28 + 0x2f8) == 0) {
                        if (*(undefined8 **)(lVar28 + 0x1e8) <= puVar15) goto LAB_010b1868;
                        if (puVar15 < *(undefined8 **)(lVar28 + 0x1d8)) {
                          if (puVar15 < *(undefined8 **)(lVar28 + 0x1e0)) goto LAB_010b1868;
                          uVar19 = *(undefined8 *)(lVar28 + 0x1c0);
                          *(undefined8 **)(lVar28 + 0x1c0) = puVar15;
                          *puVar15 = uVar19;
                        }
                        else {
                          uVar19 = *(undefined8 *)(lVar28 + 0x1d0);
                          *(undefined8 **)(lVar28 + 0x1d0) = puVar15;
                          *puVar15 = uVar19;
                        }
                      }
                      else {
                        measureAllocationSize(lVar28,puVar15);
                      }
                    }
                    if (lVar23 == 0) {
                      puVar17 = (____u8)sqlite3MPrintf(lVar28,"%s.%s.%s",local_c0,local_88,pcVar40);
                    }
                    else {
                      pcVar40 = *(c_char **)(*(long *)(lVar23 + 0x20) + lVar42 * 0x18 + 0x10);
                      if (pcVar40 == (c_char *)0x0) {
                        puVar17 = (____u8)0x0;
                      }
                      else {
                        uVar14 = strlen(pcVar40);
                        if (lVar28 == 0) {
                          puVar17 = (____u8)sqlite3Malloc(uVar14 + 1);
                        }
                        else {
                          puVar17 = (____u8)sqlite3DbMallocRawNN(lVar28,uVar14 + 1);
                        }
                        if (puVar17 != (____u8)0x0) {
                          memcpyFast(puVar17,pcVar40,uVar14 + 1);
                        }
                      }
                    }
                    bVar5 = *(byte *)((long)local_80 + (long)iVar11 * 0x18 + 1);
                    *(____u8 *)(local_80 + (long)iVar11 * 6 + -2) = puVar17;
                    *(byte *)((long)local_80 + (long)iVar11 * 0x18 + 1) = bVar5 & 0xfc | 2;
                  }
                }
                if (pcVar43 != (c_char *)0x0) {
                  if (lVar28 == 0) {
LAB_010b199c:
                    if (sqlite3Config != 0) {
                      iVar11 = (*DAT_01118580)(pcVar43);
                      sqlite3Stat = sqlite3Stat - iVar11;
                      DAT_0111a540 = DAT_0111a540 + -1;
                    }
                    (*DAT_01118570)(pcVar43);
                  }
                  else if (*(long *)(lVar28 + 0x2f8) == 0) {
                    if (*(c_char **)(lVar28 + 0x1e8) <= pcVar43) goto LAB_010b199c;
                    if (pcVar43 < *(c_char **)(lVar28 + 0x1d8)) {
                      if (pcVar43 < *(c_char **)(lVar28 + 0x1e0)) goto LAB_010b199c;
                      uVar19 = *(undefined8 *)(lVar28 + 0x1c0);
                      *(c_char **)(lVar28 + 0x1c0) = pcVar43;
                      *(undefined8 *)pcVar43 = uVar19;
                    }
                    else {
                      uVar19 = *(undefined8 *)(lVar28 + 0x1d0);
                      *(c_char **)(lVar28 + 0x1d0) = pcVar43;
                      *(undefined8 *)pcVar43 = uVar19;
                    }
                  }
                  else {
                    measureAllocationSize(lVar28,pcVar43);
                  }
                }
                bVar21 = true;
              }
            }
            else {
              lVar27 = *(long *)(lVar23 + 0x20) + lVar42 * 0x18;
              if ((*(byte *)(lVar27 + 0x19) & 3) == 2) {
                pcVar18 = *(char **)(lVar27 + 0x10);
                cVar25 = *pcVar18;
                while ((pcVar18 = pcVar18 + 1, cVar25 != '\0' && (cVar25 != '.'))) {
                  cVar25 = *pcVar18;
                }
                lVar27 = 0;
                uVar31 = 1;
                cVar25 = *pcVar18;
                while ((cVar25 != '\0' && (cVar25 != '.'))) {
                  lVar27 = lVar27 + 1;
                  uVar31 = uVar31 + 1;
                  cVar25 = pcVar18[lVar27];
                }
                if (lVar27 != 0) {
                  lVar35 = 0;
                  do {
                    if ((ulong)(byte)pcVar18[lVar35] == 0) {
                      cVar25 = '\0';
                      cVar6 = sqlite3UpperToLower[pbVar13[lVar35]];
LAB_010b13c8:
                      if (cVar25 != cVar6) goto LAB_010b12f4;
                      break;
                    }
                    cVar25 = sqlite3UpperToLower[(byte)pcVar18[lVar35]];
                    cVar6 = sqlite3UpperToLower[pbVar13[lVar35]];
                    if (cVar25 != cVar6) goto LAB_010b13c8;
                    uVar31 = uVar31 - 1;
                    lVar35 = lVar35 + 1;
                  } while (1 < uVar31);
                }
                if (pbVar13[lVar27] == 0) goto LAB_010b13d8;
              }
            }
            goto LAB_010b12f4;
          }
          goto LAB_010b11d8;
        }
        goto LAB_010b1a2c;
      }
      goto LAB_010b1a40;
    }
    if ((*pcVar18 == -0x74) && (**(char **)(pcVar18 + 0x18) == -0x4d)) {
      pbVar13 = *(byte **)(*(long *)(pcVar18 + 0x10) + 8);
      goto LAB_010b11b0;
    }
    if (local_80 == (int *)0x0) {
      local_80 = (int *)sqlite3ExprListAppendNew(*plVar44,pcVar18);
LAB_010b1a6c:
      if (local_80 != (int *)0x0) goto LAB_010b10e8;
      local_80 = (int *)0x0;
    }
    else {
      iVar11 = *local_80;
      if (local_80[1] <= iVar11) {
        local_80 = (int *)sqlite3ExprListAppendGrow(*plVar44);
        goto LAB_010b1a6c;
      }
      *local_80 = iVar11 + 1;
      (local_80 + (long)iVar11 * 6 + 4)[0] = 0;
      (local_80 + (long)iVar11 * 6 + 4)[1] = 0;
      (local_80 + (long)iVar11 * 6 + 6)[0] = 0;
      (local_80 + (long)iVar11 * 6 + 6)[1] = 0;
      *(char **)(local_80 + (long)iVar11 * 6 + 2) = pcVar18;
LAB_010b10e8:
      iVar11 = *local_80;
      *(undefined8 *)(local_80 + (long)iVar11 * 6 + -2) = *(undefined8 *)(puVar41 + 2);
      *(byte *)((long)local_80 + (long)iVar11 * 0x18 + 1) =
           *(byte *)((long)local_80 + (long)iVar11 * 0x18 + 1) & 0xfc |
           *(byte *)((long)puVar41 + 0x11) & 3;
      puVar41[2] = 0;
      puVar41[3] = 0;
    }
    puVar41[0] = 0;
    puVar41[1] = 0;
  }
  exprListDeleteNN(lVar28,puVar1);
  *(int **)(param_2 + 0x20) = local_80;
  goto LAB_010b1aa8;
LAB_010b15d0:
  bVar21 = true;
LAB_010b12f4:
  lVar42 = lVar42 + 1;
  if (*(short *)((long)puVar12 + 0x36) <= lVar42) goto LAB_010b11d0;
  goto LAB_010b1304;
LAB_010b145c:
  uVar32 = uVar32 + 1;
  if (uVar32 == *(uint *)(plVar26 + 1)) goto LAB_010b1468;
  goto LAB_010b141c;
LAB_010b11d0:
  iVar11 = *piVar2;
LAB_010b11d8:
  lVar33 = lVar33 + 1;
  plVar37 = plVar37 + 0xe;
  if (iVar11 <= lVar33) goto LAB_010b1a2c;
  goto LAB_010b11e8;
}

