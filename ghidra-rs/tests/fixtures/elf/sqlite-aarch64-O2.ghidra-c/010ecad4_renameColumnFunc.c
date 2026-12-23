
void renameColumnFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  ushort uVar2;
  bool bVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  ulong *puVar8;
  undefined8 *puVar9;
  long **pplVar10;
  char *pcVar11;
  ulong uVar12;
  byte *pbVar13;
  long *plVar14;
  undefined8 *puVar15;
  byte *pbVar16;
  int *piVar17;
  uint *puVar18;
  long lVar19;
  long *plVar20;
  long *plVar21;
  byte *pbVar22;
  long lVar23;
  long lVar24;
  ulong uVar25;
  long *plVar26;
  long lVar27;
  int iVar28;
  long lVar29;
  undefined8 uVar30;
  long lVar31;
  byte *pbVar32;
  ulong uVar33;
  undefined8 uVar34;
  undefined8 local_260;
  long local_258;
  undefined1 *local_250;
  code *pcStack_248;
  code *local_240;
  undefined8 uStack_238;
  undefined8 local_230;
  long **pplStack_228;
  undefined1 auStack_220 [8];
  long local_218;
  uint local_208;
  undefined8 *local_178;
  undefined8 *local_e8;
  long local_e0;
  long local_d8;
  long *local_98;
  long *local_90;
  int iStack_88;
  int iStack_84;
  undefined8 *local_80;
  undefined8 uStack_78;
  
  lVar7 = *param_3;
  lVar24 = *(long *)(*param_1 + 0x28);
  if (lVar7 == 0) {
LAB_010ecb54:
    lVar27 = 0;
    lVar7 = param_3[3];
    if (lVar7 != 0) goto LAB_010ecb60;
LAB_010ecba8:
    uVar34 = 0;
    lVar7 = param_3[4];
joined_r0x010ecb84:
    if (lVar7 == 0) goto LAB_010ecbec;
LAB_010ecbb4:
    if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
      pbVar32 = *(byte **)(lVar7 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010ecbec;
      pbVar32 = (byte *)valueToText(lVar7,1);
    }
  }
  else {
    if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
      lVar27 = *(long *)(lVar7 + 0x10);
      lVar7 = param_3[3];
    }
    else {
      if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010ecb54;
      lVar27 = valueToText(lVar7,1);
      lVar7 = param_3[3];
    }
    if (lVar7 == 0) goto LAB_010ecba8;
LAB_010ecb60:
    if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
      uVar34 = *(undefined8 *)(lVar7 + 0x10);
      lVar7 = param_3[4];
      goto joined_r0x010ecb84;
    }
    if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010ecba8;
    uVar34 = valueToText(lVar7,1);
    lVar7 = param_3[4];
    if (lVar7 != 0) goto LAB_010ecbb4;
LAB_010ecbec:
    pbVar32 = (byte *)0x0;
  }
  puVar8 = (ulong *)param_3[5];
  uVar2 = (ushort)puVar8[1];
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) != 0) && (puVar8[2] != 0)) {
        uVar33 = memIntValue();
        goto LAB_010ecc3c;
      }
      uVar33 = 0;
      lVar7 = param_3[6];
    }
    else {
      uVar33 = doubleToInt64(*puVar8);
LAB_010ecc3c:
      lVar7 = param_3[6];
    }
    if (lVar7 != 0) goto LAB_010ecc58;
LAB_010ecc94:
    local_258 = 0;
  }
  else {
    uVar33 = *puVar8;
    lVar7 = param_3[6];
    if (lVar7 == 0) goto LAB_010ecc94;
LAB_010ecc58:
    if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
      local_258 = *(long *)(lVar7 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010ecc94;
      local_258 = valueToText(lVar7,1);
    }
  }
  puVar9 = (undefined8 *)param_3[7];
  uVar2 = *(ushort *)(puVar9 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar9[2] == 0)) {
        local_260 = 0;
      }
      else {
        local_260 = memIntValue();
      }
    }
    else {
      local_260 = doubleToInt64(*puVar9);
    }
  }
  else {
    local_260 = *puVar9;
  }
  puVar8 = (ulong *)param_3[8];
  uVar2 = (ushort)puVar8[1];
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar8[2] == 0)) {
        uVar25 = 0;
      }
      else {
        uVar25 = memIntValue();
      }
    }
    else {
      uVar25 = doubleToInt64(*puVar8);
    }
  }
  else {
    uVar25 = *puVar8;
  }
  if ((((lVar27 == 0) || (pbVar32 == (byte *)0x0)) || (local_258 == 0)) ||
     (iVar6 = (int)uVar33, iVar6 < 0)) {
    return;
  }
  uVar12 = (ulong)*(uint *)(lVar24 + 0x28);
  uVar30 = *(undefined8 *)(lVar24 + 0x1f0);
  if (0 < (int)*(uint *)(lVar24 + 0x28)) {
    puVar9 = (undefined8 *)(*(long *)(lVar24 + 0x20) + 8);
    do {
      puVar15 = (undefined8 *)*puVar9;
      if (puVar15 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar15[1] + 8) = *puVar15;
      }
      uVar12 = uVar12 - 1;
      puVar9 = puVar9 + 4;
    } while (uVar12 != 0);
  }
  puVar9 = (undefined8 *)sqlite3FindTable(lVar24,pbVar32,uVar34);
  if (puVar9 == (undefined8 *)0x0) {
    return;
  }
  if (*(short *)((long)puVar9 + 0x36) <= iVar6) {
    return;
  }
  lVar7 = (uVar33 & 0x7fffffff) * 0x10;
  lVar31 = *(long *)(puVar9[1] + lVar7);
  iStack_84 = iVar6;
  if (iVar6 == *(short *)((long)puVar9 + 0x34)) {
    iStack_84 = -1;
  }
  local_90 = (long *)0x0;
  uStack_78 = 0;
  local_80 = (undefined8 *)0x0;
  iStack_88 = 0;
  *(undefined8 *)(lVar24 + 0x1f0) = 0;
  uVar4 = renameParseSql(auStack_220,uVar34,lVar24,lVar27,uVar25 & 0xffffffff);
  plVar14 = local_90;
  pcStack_248 = renameColumnExprCb;
  local_240 = renameColumnSelectCb;
  uStack_238 = 0;
  pplStack_228 = &local_90;
  local_230 = 0;
  local_250 = auStack_220;
  local_80 = puVar9;
  if (uVar4 == 0) {
    if (local_e8 == (undefined8 *)0x0) {
      if (local_e0 == 0) {
        uVar4 = renameResolveTrigger(auStack_220);
        if (uVar4 != 0) goto LAB_010ed524;
        lVar7 = *(long *)(local_d8 + 0x38);
        if (lVar7 != 0) {
          do {
            if ((*(long *)(lVar7 + 0x18) != 0) &&
               (puVar15 = (undefined8 *)
                          sqlite3LocateTable(auStack_220,0,*(long *)(lVar7 + 0x18),uVar34),
               puVar15 == puVar9)) {
              if (*(long *)(lVar7 + 0x40) != 0) {
                renameColumnElistNames
                          (auStack_220,&local_90,*(undefined8 *)(*(long *)(lVar7 + 0x40) + 0x10),
                           lVar31);
              }
              plVar14 = *(long **)(lVar7 + 0x38);
              if ((plVar14 != (long *)0x0) && (uVar4 = *(uint *)(plVar14 + 1), 0 < (int)uVar4)) {
                lVar29 = *plVar14;
                uVar33 = 0;
                plVar14 = local_90;
                iVar6 = iStack_88;
LAB_010ed034:
                if (lVar31 != 0) {
                  lVar23 = *(long *)(lVar29 + uVar33 * 0x10);
                  if (lVar23 != 0) {
                    lVar19 = 0;
                    do {
                      bVar1 = *(byte *)(lVar23 + lVar19);
                      if (bVar1 == *(byte *)(lVar31 + lVar19)) {
                        if (bVar1 == 0) goto code_r0x010ed074;
                      }
                      else if (sqlite3UpperToLower[bVar1] !=
                               sqlite3UpperToLower[*(byte *)(lVar31 + lVar19)]) break;
                      lVar19 = lVar19 + 1;
                    } while( true );
                  }
                }
                goto LAB_010ed028;
              }
LAB_010ed0a8:
              puVar18 = *(uint **)(lVar7 + 0x30);
              if ((puVar18 != (uint *)0x0) && (uVar4 = *puVar18, 0 < (int)uVar4)) {
                uVar33 = 0;
                plVar14 = local_90;
                iVar6 = iStack_88;
LAB_010ed0f8:
                if (lVar31 != 0) {
                  lVar29 = *(long *)(puVar18 + uVar33 * 6 + 4);
                  if ((*(byte *)((long)puVar18 + uVar33 * 0x18 + 0x19) & 3) == 0 && lVar29 != 0) {
                    lVar23 = 0;
                    do {
                      bVar1 = *(byte *)(lVar29 + lVar23);
                      if (bVar1 == *(byte *)(lVar31 + lVar23)) {
                        if (bVar1 == 0) goto code_r0x010ed148;
                      }
                      else if (sqlite3UpperToLower[bVar1] !=
                               sqlite3UpperToLower[*(byte *)(lVar31 + lVar23)]) break;
                      lVar23 = lVar23 + 1;
                    } while( true );
                  }
                }
                goto LAB_010ed0ec;
              }
            }
LAB_010ecf9c:
            lVar7 = *(long *)(lVar7 + 0x50);
          } while (lVar7 != 0);
        }
        if (local_178 == puVar9) {
          renameColumnIdlistNames(auStack_220,&local_90,*(undefined8 *)(local_d8 + 0x20),lVar31);
        }
        renameWalkTrigger(&local_250,local_d8);
      }
      else {
        sqlite3WalkExprList(&local_250,*(undefined8 *)(local_e0 + 0x50));
        if (*(long *)(local_e0 + 0x48) != 0) {
          walkExpr(&local_250);
        }
      }
    }
    else {
      if (*(char *)((long)local_e8 + 0x3f) == '\0') {
        pbVar13 = (byte *)*local_e8;
        if (pbVar13 != (byte *)0x0) {
          pbVar16 = pbVar32;
          do {
            bVar1 = *pbVar16;
            if (bVar1 == *pbVar13) {
              if (bVar1 == 0) goto code_r0x010ecf0c;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar13]) break;
            pbVar16 = pbVar16 + 1;
            pbVar13 = pbVar13 + 1;
          } while( true );
        }
        bVar3 = false;
        local_80 = local_e8;
        goto LAB_010ed384;
      }
      if (*(char *)((long)local_e8 + 0x3f) == '\x02') {
        lVar7 = local_e8[8];
        local_208 = 0;
        *(uint *)(lVar7 + 4) = *(uint *)(lVar7 + 4) & 0xffdfffff;
        sqlite3SelectPrep(auStack_220,lVar7,0);
        uVar4 = local_208;
        if (*(char *)(lVar24 + 99) != '\0') {
          uVar4 = 7;
        }
        if (uVar4 != 0) goto LAB_010ed524;
        sqlite3WalkSelect(&local_250,lVar7);
      }
    }
    goto LAB_010ed508;
  }
  goto LAB_010ed524;
code_r0x010ed074:
  if (local_98 != (long *)0x0) {
    plVar26 = local_98;
    pplVar10 = &local_98;
    if (*local_98 != lVar23) {
      do {
        plVar21 = plVar26;
        plVar26 = (long *)plVar21[3];
        if (plVar26 == (long *)0x0) goto LAB_010ed028;
      } while (*plVar26 != lVar23);
      pplVar10 = (long **)(plVar21 + 3);
    }
    iVar6 = iVar6 + 1;
    *pplVar10 = (long *)plVar26[3];
    plVar26[3] = (long)plVar14;
    plVar14 = plVar26;
    local_90 = plVar26;
    iStack_88 = iVar6;
  }
LAB_010ed028:
  uVar33 = uVar33 + 1;
  if (uVar33 == uVar4) goto LAB_010ed0a8;
  goto LAB_010ed034;
code_r0x010ed148:
  if (local_98 != (long *)0x0) {
    plVar26 = local_98;
    pplVar10 = &local_98;
    if (*local_98 != lVar29) {
      do {
        plVar21 = plVar26;
        plVar26 = (long *)plVar21[3];
        if (plVar26 == (long *)0x0) goto LAB_010ed0ec;
      } while (*plVar26 != lVar29);
      pplVar10 = (long **)(plVar21 + 3);
    }
    iVar6 = iVar6 + 1;
    *pplVar10 = (long *)plVar26[3];
    plVar26[3] = (long)plVar14;
    plVar14 = plVar26;
    local_90 = plVar26;
    iStack_88 = iVar6;
  }
LAB_010ed0ec:
  uVar33 = uVar33 + 1;
  if (uVar33 == uVar4) goto LAB_010ecf9c;
  goto LAB_010ed0f8;
code_r0x010ecf0c:
  local_80 = local_e8;
  if (((iVar6 < *(short *)((long)local_e8 + 0x36)) &&
      (lVar7 = *(long *)(local_e8[1] + lVar7), lVar7 != 0)) && (local_98 != (long *)0x0)) {
    plVar26 = local_98;
    if (*local_98 == lVar7) {
      pplVar10 = &local_98;
    }
    else {
      do {
        plVar21 = plVar26;
        plVar26 = (long *)plVar21[3];
        if (plVar26 == (long *)0x0) goto LAB_010ed1d8;
      } while (*plVar26 != lVar7);
      pplVar10 = (long **)(plVar21 + 3);
    }
    local_90 = plVar26;
    *pplVar10 = (long *)plVar26[3];
    plVar26[3] = (long)plVar14;
    iStack_88 = iStack_88 + 1;
  }
LAB_010ed1d8:
  plVar14 = local_90;
  if ((iStack_84 < 0) && (local_98 != (long *)0x0)) {
    plVar26 = local_98;
    if (*local_98 == (long)local_e8 + 0x34) {
      pplVar10 = &local_98;
    }
    else {
      do {
        plVar21 = plVar26;
        plVar26 = (long *)plVar21[3];
        if (plVar26 == (long *)0x0) goto LAB_010ed240;
      } while (*plVar26 != (long)local_e8 + 0x34);
      pplVar10 = (long **)(plVar21 + 3);
    }
    local_90 = plVar26;
    *pplVar10 = (long *)plVar26[3];
    plVar26[3] = (long)plVar14;
    iStack_88 = iStack_88 + 1;
  }
LAB_010ed240:
  sqlite3WalkExprList(&local_250,local_e8[4]);
  for (lVar7 = local_e8[2]; lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x28)) {
    piVar17 = *(int **)(lVar7 + 0x50);
    if ((piVar17 != (int *)0x0) && (iVar28 = *piVar17, 0 < iVar28)) {
      plVar14 = (long *)(piVar17 + 2);
      for (; ((*plVar14 == 0 || (iVar5 = walkExpr(&local_250), iVar5 == 0)) && (1 < iVar28));
          iVar28 = iVar28 + -1) {
        plVar14 = plVar14 + 3;
      }
    }
  }
  puVar9 = local_e8;
  for (lVar7 = local_e0; local_e8 = puVar9, lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x28)) {
    piVar17 = *(int **)(lVar7 + 0x50);
    if ((piVar17 != (int *)0x0) && (iVar28 = *piVar17, 0 < iVar28)) {
      plVar14 = (long *)(piVar17 + 2);
      for (; ((*plVar14 == 0 || (iVar5 = walkExpr(&local_250), iVar5 == 0)) && (1 < iVar28));
          iVar28 = iVar28 + -1) {
        plVar14 = plVar14 + 3;
      }
    }
    puVar9 = local_e8;
  }
  if (0 < *(short *)((long)puVar9 + 0x36)) {
    lVar7 = 0;
    lVar29 = 0xc;
    do {
      uVar2 = *(ushort *)(puVar9[1] + lVar29);
      if ((uVar2 != 0) && (*(char *)((long)puVar9 + 0x3f) == '\0')) {
        piVar17 = (int *)puVar9[10];
        if ((piVar17 != (int *)0x0) &&
           (((int)(uint)uVar2 <= *piVar17 && (*(long *)(piVar17 + (ulong)uVar2 * 6 + -4) != 0)))) {
          walkExpr(&local_250);
          puVar9 = local_e8;
        }
      }
      lVar7 = lVar7 + 1;
      lVar29 = lVar29 + 0x10;
    } while (lVar7 < *(short *)((long)puVar9 + 0x36));
  }
  bVar3 = true;
  local_e8 = puVar9;
LAB_010ed384:
  lVar7 = local_e8[9];
  if (lVar7 != 0) {
    plVar14 = local_90;
    iVar28 = iStack_88;
    do {
      uVar4 = *(uint *)(lVar7 + 0x28);
      if (0 < (int)uVar4) {
        pbVar13 = *(byte **)(lVar7 + 0x10);
        uVar33 = 0;
        plVar26 = plVar14;
LAB_010ed3f4:
        plVar14 = plVar26;
        if (((bVar3) && (piVar17 = (int *)(lVar7 + 0x40 + uVar33 * 0x10), *piVar17 == iVar6)) &&
           (local_98 != (long *)0x0)) {
          pplVar10 = &local_98;
          plVar21 = local_98;
          plVar14 = local_98;
          if ((int *)*local_98 != piVar17) {
            do {
              plVar20 = plVar21;
              plVar21 = (long *)plVar20[3];
              plVar14 = plVar26;
              if (plVar21 == (long *)0x0) goto LAB_010ed458;
            } while ((int *)*plVar21 != piVar17);
            pplVar10 = (long **)(plVar20 + 3);
            plVar14 = plVar21;
          }
          iVar28 = iVar28 + 1;
          local_90 = plVar14;
          iStack_88 = iVar28;
          *pplVar10 = (long *)plVar14[3];
          plVar14[3] = (long)plVar26;
        }
LAB_010ed458:
        if (pbVar13 != (byte *)0x0) {
          pbVar22 = pbVar32;
          pbVar16 = pbVar13;
          do {
            bVar1 = *pbVar16;
            if (bVar1 == *pbVar22) {
              if (bVar1 == 0) goto code_r0x010ed494;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar22]) break;
            pbVar16 = pbVar16 + 1;
            pbVar22 = pbVar22 + 1;
          } while( true );
        }
        goto LAB_010ed3e8;
      }
LAB_010ed3a4:
      lVar7 = *(long *)(lVar7 + 8);
    } while (lVar7 != 0);
  }
LAB_010ed508:
  uVar4 = renameEditSql(param_1,&local_90,lVar27,local_258,local_260);
  if (uVar4 == 0) goto LAB_010ed5d0;
LAB_010ed524:
  if (local_218 == 0) {
    *(uint *)((long)param_1 + 0x24) = uVar4;
    if ((*(ushort *)(*param_1 + 8) & 1) != 0) {
      if (uVar4 == 0x204) {
        pcVar11 = "abort due to ROLLBACK";
      }
      else if (uVar4 == 0x65) {
        pcVar11 = "no more rows available";
      }
      else if (uVar4 == 100) {
        pcVar11 = "another row available";
      }
      else {
        uVar4 = uVar4 & 0xff;
        if ((uVar4 < 0x1d) && ((1L << ((ulong)uVar4 & 0x3f) & 0x1410004U) == 0)) {
          pcVar11 = (&sqlite3ErrStr_aMsg)[uVar4];
        }
        else {
          pcVar11 = "unknown error";
        }
      }
      sqlite3VdbeMemSetStr(*param_1,pcVar11,0xffffffffffffffff,1,0);
    }
  }
  else {
    renameColumnParseError(param_1,"",param_3[1],param_3[2],auStack_220);
  }
LAB_010ed5d0:
  renameParseCleanup(auStack_220);
  plVar14 = local_90;
joined_r0x010ed5dc:
  if (plVar14 == (long *)0x0) {
    *(undefined8 *)(lVar24 + 0x1f0) = uVar30;
    return;
  }
  plVar26 = (long *)plVar14[3];
  if (lVar24 != 0) {
    if (*(long *)(lVar24 + 0x2f8) != 0) {
      measureAllocationSize(lVar24,plVar14);
      plVar14 = plVar26;
      goto joined_r0x010ed5dc;
    }
    if (plVar14 < *(long **)(lVar24 + 0x1e8)) {
      if (plVar14 < *(long **)(lVar24 + 0x1d8)) {
        if (plVar14 < *(long **)(lVar24 + 0x1e0)) goto LAB_010ed640;
        lVar7 = *(long *)(lVar24 + 0x1c0);
        *(long **)(lVar24 + 0x1c0) = plVar14;
        *plVar14 = lVar7;
        plVar14 = plVar26;
      }
      else {
        lVar7 = *(long *)(lVar24 + 0x1d0);
        *(long **)(lVar24 + 0x1d0) = plVar14;
        *plVar14 = lVar7;
        plVar14 = plVar26;
      }
      goto joined_r0x010ed5dc;
    }
  }
LAB_010ed640:
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(plVar14);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar14);
  plVar14 = plVar26;
  goto joined_r0x010ed5dc;
code_r0x010ed494:
  lVar29 = *(long *)(lVar7 + uVar33 * 0x10 + 0x48);
  if ((lVar29 != 0) && (lVar31 != 0)) {
    lVar23 = 0;
    do {
      bVar1 = *(byte *)(lVar29 + lVar23);
      if (bVar1 == *(byte *)(lVar31 + lVar23)) {
        if (bVar1 == 0) goto code_r0x010ed4d4;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar31 + lVar23)]) break;
      lVar23 = lVar23 + 1;
    } while( true );
  }
  goto LAB_010ed3e8;
code_r0x010ed4d4:
  if (local_98 != (long *)0x0) {
    pplVar10 = &local_98;
    plVar26 = local_98;
    if (*local_98 != lVar29) {
      do {
        plVar21 = plVar26;
        plVar26 = (long *)plVar21[3];
        if (plVar26 == (long *)0x0) goto LAB_010ed3e8;
      } while (*plVar26 != lVar29);
      pplVar10 = (long **)(plVar21 + 3);
    }
    iVar28 = iVar28 + 1;
    local_90 = plVar26;
    iStack_88 = iVar28;
    *pplVar10 = (long *)plVar26[3];
    plVar26[3] = (long)plVar14;
    plVar14 = plVar26;
  }
LAB_010ed3e8:
  uVar33 = uVar33 + 1;
  plVar26 = plVar14;
  if (uVar33 == uVar4) goto LAB_010ed3a4;
  goto LAB_010ed3f4;
}

