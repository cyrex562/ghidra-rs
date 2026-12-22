
void renameColumnFunc(long *param_1,undefined8 param_2,long *param_3)

{
  short sVar1;
  ushort uVar2;
  long lVar3;
  undefined8 uVar4;
  int iVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  long lVar11;
  undefined8 uVar12;
  long lVar13;
  long lVar14;
  long *plVar15;
  long lVar16;
  undefined8 *puVar17;
  long **pplVar18;
  undefined1 **ppuVar19;
  undefined8 uVar20;
  int *piVar21;
  ulong uVar22;
  int *piVar23;
  long in_FS_OFFSET;
  long local_278;
  undefined1 local_228 [16];
  undefined1 local_218 [16];
  undefined1 *local_208;
  code *local_200;
  code *pcStack_1f8;
  undefined1 local_1f0 [16];
  undefined1 *local_1e0;
  undefined1 local_1d8 [8];
  long local_1d0;
  int local_1c0;
  long local_130;
  undefined8 *local_a0;
  long local_98;
  long local_90;
  long *local_50 [2];
  long local_40;
  
  lVar14 = *param_3;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = *(long *)(*param_1 + 0x28);
  lVar11 = 0;
  if (lVar14 != 0) {
    if (((~*(ushort *)(lVar14 + 8) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      lVar11 = *(long *)(lVar14 + 0x10);
    }
    else if ((*(ushort *)(lVar14 + 8) & 1) == 0) {
      lVar11 = valueToText(lVar14,1);
    }
    else {
      lVar11 = 0;
    }
  }
  lVar14 = param_3[3];
  uVar12 = 0;
  if (lVar14 != 0) {
    if (((~*(ushort *)(lVar14 + 8) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      uVar12 = *(undefined8 *)(lVar14 + 0x10);
    }
    else if ((*(ushort *)(lVar14 + 8) & 1) == 0) {
      uVar12 = valueToText(lVar14,1);
    }
    else {
      uVar12 = 0;
    }
  }
  lVar14 = param_3[4];
  lVar13 = 0;
  if (lVar14 != 0) {
    if (((~*(ushort *)(lVar14 + 8) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
      lVar13 = *(long *)(lVar14 + 0x10);
    }
    else if ((*(ushort *)(lVar14 + 8) & 1) == 0) {
      lVar13 = valueToText(lVar14,1);
    }
    else {
      lVar13 = 0;
    }
  }
  iVar5 = sqlite3VdbeIntValue(param_3[5]);
  lVar14 = param_3[6];
  if (lVar14 == 0) {
LAB_004a5b30:
    sqlite3VdbeIntValue(param_3[7]);
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3VdbeIntValue(param_3[8]);
      return;
    }
    goto LAB_004a6477;
  }
  if (((~*(ushort *)(lVar14 + 8) & 0x202) == 0) && (*(char *)(lVar14 + 10) == '\x01')) {
    local_278 = *(long *)(lVar14 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar14 + 8) & 1) != 0) goto LAB_004a5b30;
    local_278 = valueToText(lVar14,1);
  }
  uVar6 = sqlite3VdbeIntValue(param_3[7]);
  uVar7 = sqlite3VdbeIntValue(param_3[8]);
  if (((lVar11 != 0 && lVar13 != 0) && -1 < iVar5) && (local_278 != 0)) {
    uVar4 = *(undefined8 *)(lVar3 + 0x1f0);
    if (0 < *(int *)(lVar3 + 0x28)) {
      lVar14 = *(long *)(lVar3 + 0x20);
      lVar16 = (long)*(int *)(lVar3 + 0x28) * 0x20 + lVar14;
      do {
        puVar17 = *(undefined8 **)(lVar14 + 8);
        if (puVar17 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar17[1] + 8) = *puVar17;
        }
        lVar14 = lVar14 + 0x20;
      } while (lVar14 != lVar16);
    }
    lVar14 = sqlite3FindTable(lVar3,lVar13,uVar12);
    if ((lVar14 != 0) && (iVar5 < *(short *)(lVar14 + 0x36))) {
      uVar20 = *(undefined8 *)(*(long *)(lVar14 + 8) + (long)iVar5 * 0x10);
      local_218 = (undefined1  [16])0x0;
      sVar1 = *(short *)(lVar14 + 0x34);
      *(undefined8 *)(lVar3 + 0x1f0) = 0;
      local_228._12_4_ = -1;
      if (sVar1 != iVar5) {
        local_228._12_4_ = iVar5;
      }
      local_228._0_12_ = SUB1612((undefined1  [16])0x0,0);
      iVar8 = renameParseSql(local_1d8,uVar12,lVar3,lVar11,uVar7);
      ppuVar19 = &local_208;
      local_1f0 = (undefined1  [16])0x0;
      local_218._0_8_ = lVar14;
      local_200 = renameColumnExprCb;
      pcStack_1f8 = renameColumnSelectCb;
      local_208 = local_1d8;
      local_1e0 = local_228;
      if (iVar8 == 0) {
        if (local_a0 != (undefined8 *)0x0) {
          if (*(char *)((long)local_a0 + 0x3f) != '\x02') {
            if (*(char *)((long)local_a0 + 0x3f) == '\0') {
              puVar17 = local_a0;
              uVar9 = sqlite3_stricmp(lVar13,*local_a0);
              local_218._0_8_ = puVar17;
              uVar22 = (ulong)uVar9;
              if (uVar9 == 0) {
                uVar7 = local_228._12_4_;
                if ((iVar5 < *(short *)((long)puVar17 + 0x36)) &&
                   (lVar14 = *(long *)(puVar17[1] + (long)iVar5 * 0x10), lVar14 != 0)) {
                  pplVar18 = local_50;
                  plVar15 = local_50[0];
                  if (local_50[0] != (long *)0x0) {
                    do {
                      if (lVar14 == *plVar15) {
                        *pplVar18 = (long *)plVar15[3];
                        local_228._8_4_ = local_228._8_4_ + 1;
                        plVar15[3] = local_228._0_8_;
                        local_228._0_8_ = plVar15;
                        goto LAB_004a5ea6;
                      }
                      pplVar18 = (long **)(plVar15 + 3);
                      plVar15 = (long *)plVar15[3];
                    } while (plVar15 != (long *)0x0);
                    if ((int)local_228._12_4_ < 0) goto LAB_004a642e;
                  }
                }
                else {
LAB_004a5ea6:
                  if (((int)uVar7 < 0) && (local_50[0] != (long *)0x0)) {
LAB_004a642e:
                    pplVar18 = local_50;
                    plVar15 = local_50[0];
                    do {
                      if ((long)puVar17 + 0x34 == *plVar15) {
                        *pplVar18 = (long *)plVar15[3];
                        local_228._8_4_ = local_228._8_4_ + 1;
                        plVar15[3] = local_228._0_8_;
                        local_228._0_8_ = plVar15;
                        break;
                      }
                      pplVar18 = (long **)(plVar15 + 3);
                      plVar15 = (long *)plVar15[3];
                    } while (plVar15 != (long *)0x0);
                  }
                }
                piVar23 = (int *)puVar17[4];
                if (piVar23 != (int *)0x0) {
                  iVar8 = *piVar23;
                  if (0 < iVar8) {
                    plVar15 = (long *)(piVar23 + 2);
                    do {
                      if ((*plVar15 != 0) && (iVar10 = walkExpr(ppuVar19), iVar10 != 0)) break;
                      plVar15 = plVar15 + 3;
                    } while ((long *)(piVar23 + (ulong)(iVar8 - 1) * 6 + 8) != plVar15);
                    uVar22 = 0;
                    puVar17 = local_a0;
                  }
                }
                lVar14 = puVar17[2];
                if (lVar14 != 0) {
                  do {
                    piVar23 = *(int **)(lVar14 + 0x50);
                    if ((piVar23 != (int *)0x0) && (iVar8 = *piVar23, 0 < iVar8)) {
                      plVar15 = (long *)(piVar23 + 2);
                      do {
                        if ((*plVar15 != 0) && (iVar10 = walkExpr(ppuVar19), iVar10 != 0)) break;
                        plVar15 = plVar15 + 3;
                      } while ((long *)(piVar23 + (ulong)(iVar8 - 1) * 6 + 8) != plVar15);
                    }
                    lVar14 = *(long *)(lVar14 + 0x28);
                  } while (lVar14 != 0);
                }
                if (local_98 != 0) {
                  lVar14 = local_98;
                  do {
                    piVar23 = *(int **)(lVar14 + 0x50);
                    if ((piVar23 != (int *)0x0) && (iVar8 = *piVar23, 0 < iVar8)) {
                      plVar15 = (long *)(piVar23 + 2);
                      do {
                        if ((*plVar15 != 0) && (iVar10 = walkExpr(ppuVar19), iVar10 != 0)) break;
                        plVar15 = plVar15 + 3;
                      } while ((long *)(piVar23 + (ulong)(iVar8 - 1) * 6 + 8) != plVar15);
                    }
                    lVar14 = *(long *)(lVar14 + 0x28);
                  } while (lVar14 != 0);
                }
                puVar17 = local_a0;
                if (0 < *(short *)((long)local_a0 + 0x36)) {
                  lVar14 = 0;
                  do {
                    uVar2 = *(ushort *)(lVar14 * 0x10 + puVar17[1] + 0xc);
                    if ((uVar2 != 0) && (*(char *)((long)puVar17 + 0x3f) == '\0')) {
                      piVar23 = (int *)puVar17[10];
                      if (piVar23 != (int *)0x0) {
                        if (((int)(uint)uVar2 <= *piVar23) &&
                           (*(long *)(piVar23 + (long)(int)(uVar2 - 1) * 6 + 2) != 0)) {
                          walkExpr(ppuVar19);
                          puVar17 = local_a0;
                        }
                      }
                    }
                    lVar14 = lVar14 + 1;
                  } while ((int)lVar14 < (int)*(short *)((long)puVar17 + 0x36));
                }
              }
              lVar14 = puVar17[9];
              if (lVar14 != 0) {
                do {
                  if (0 < *(int *)(lVar14 + 0x28)) {
                    piVar23 = (int *)(lVar14 + 0x40);
                    piVar21 = piVar23 + (long)*(int *)(lVar14 + 0x28) * 4;
                    do {
                      if ((((int)uVar22 == 0) && (*piVar23 == iVar5)) &&
                         (local_50[0] != (long *)0x0)) {
                        pplVar18 = local_50;
                        plVar15 = local_50[0];
                        do {
                          if ((int *)*plVar15 == piVar23) {
                            *pplVar18 = (long *)plVar15[3];
                            local_228._8_4_ = local_228._8_4_ + 1;
                            plVar15[3] = local_228._0_8_;
                            local_228._0_8_ = plVar15;
                            break;
                          }
                          pplVar18 = (long **)(plVar15 + 3);
                          plVar15 = (long *)plVar15[3];
                        } while (plVar15 != (long *)0x0);
                      }
                      iVar8 = sqlite3_stricmp(*(undefined8 *)(lVar14 + 0x10),lVar13);
                      if (iVar8 == 0) {
                        lVar16 = *(long *)(piVar23 + 2);
                        iVar8 = sqlite3_stricmp(lVar16,uVar20);
                        if (((lVar16 != 0) && (iVar8 == 0)) && (local_50[0] != (long *)0x0)) {
                          pplVar18 = local_50;
                          plVar15 = local_50[0];
                          do {
                            if (lVar16 == *plVar15) {
                              *pplVar18 = (long *)plVar15[3];
                              local_228._8_4_ = local_228._8_4_ + 1;
                              plVar15[3] = local_228._0_8_;
                              local_228._0_8_ = plVar15;
                              break;
                            }
                            pplVar18 = (long **)(plVar15 + 3);
                            plVar15 = (long *)plVar15[3];
                          } while (plVar15 != (long *)0x0);
                        }
                      }
                      piVar23 = piVar23 + 4;
                    } while (piVar23 != piVar21);
                  }
                  lVar14 = *(long *)(lVar14 + 8);
                } while (lVar14 != 0);
              }
            }
            goto LAB_004a5cf9;
          }
          lVar14 = local_a0[8];
          *(uint *)(lVar14 + 4) = *(uint *)(lVar14 + 4) & 0xffdfffff;
          local_1c0 = 0;
          sqlite3SelectPrep(local_1d8,lVar14,0);
          if (*(char *)(lVar3 + 99) == '\0') {
            iVar8 = local_1c0;
            if (local_1c0 != 0) goto LAB_004a5d20;
            sqlite3WalkSelect(ppuVar19,lVar14);
            goto LAB_004a5cf9;
          }
LAB_004a5d17:
          iVar8 = 7;
          goto LAB_004a5d20;
        }
        if (local_98 == 0) {
          iVar8 = renameResolveTrigger(local_1d8);
          if (iVar8 != 0) goto LAB_004a5d20;
          lVar13 = *(long *)(local_90 + 0x38);
          lVar16 = local_90;
          if (lVar13 != 0) {
            do {
              if ((*(long *)(lVar13 + 0x18) != 0) &&
                 (lVar16 = sqlite3LocateTable(local_1d8,0,*(long *)(lVar13 + 0x18),uVar12),
                 lVar14 == lVar16)) {
                if ((*(long *)(lVar13 + 0x40) != 0) &&
                   (lVar16 = *(long *)(*(long *)(lVar13 + 0x40) + 0x10), lVar16 != 0)) {
                  renameColumnElistNames_part_0(local_1d8,local_228,lVar16,uVar20);
                }
                puVar17 = *(undefined8 **)(lVar13 + 0x38);
                if (puVar17 != (undefined8 *)0x0) {
                  renameColumnIdlistNames_part_0_isra_0
                            (local_1d8,local_228,*puVar17,*(undefined4 *)(puVar17 + 1),uVar20);
                }
                if (*(long *)(lVar13 + 0x30) != 0) {
                  renameColumnElistNames_part_0(local_1d8,local_228,*(long *)(lVar13 + 0x30),uVar20)
                  ;
                }
              }
              lVar13 = *(long *)(lVar13 + 0x50);
            } while (lVar13 != 0);
            lVar16 = local_90;
          }
          if ((local_130 == lVar14) &&
             (puVar17 = *(undefined8 **)(lVar16 + 0x20), puVar17 != (undefined8 *)0x0)) {
            renameColumnIdlistNames_part_0_isra_0
                      (local_1d8,local_228,*puVar17,*(undefined4 *)(puVar17 + 1),uVar20);
          }
          renameWalkTrigger(ppuVar19,lVar16);
        }
        else {
          piVar23 = *(int **)(local_98 + 0x50);
          if ((piVar23 != (int *)0x0) && (iVar5 = *piVar23, 0 < iVar5)) {
            plVar15 = (long *)(piVar23 + 2);
            do {
              if ((*plVar15 != 0) && (iVar8 = walkExpr(ppuVar19), iVar8 != 0)) break;
              plVar15 = plVar15 + 3;
            } while ((long *)(piVar23 + (ulong)(iVar5 - 1) * 6 + 8) != plVar15);
          }
          if (*(long *)(local_98 + 0x48) != 0) {
            walkExpr(ppuVar19);
          }
        }
LAB_004a5cf9:
        iVar5 = renameEditSql(param_1,local_228,lVar11,local_278,uVar6);
        if (iVar5 != 0) goto LAB_004a5d17;
      }
      else {
LAB_004a5d20:
        if (local_1d0 == 0) {
          sqlite3_result_error_code(param_1,iVar8);
        }
        else {
          renameColumnParseError(param_1,"",param_3[1],param_3[2],local_1d8);
        }
      }
      renameParseCleanup(local_1d8);
      lVar14 = local_228._0_8_;
      while (lVar14 != 0) {
        lVar11 = *(long *)(lVar14 + 0x18);
        sqlite3DbFreeNN(lVar3,lVar14);
        lVar14 = lVar11;
      }
      *(undefined8 *)(lVar3 + 0x1f0) = uVar4;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004a6477:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

