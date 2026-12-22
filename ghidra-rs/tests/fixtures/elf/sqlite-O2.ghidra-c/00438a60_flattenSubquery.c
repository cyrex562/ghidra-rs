
undefined4 flattenSubquery(long *param_1,undefined1 *param_2,int param_3,uint param_4)

{
  int iVar1;
  int iVar2;
  long lVar3;
  int *piVar4;
  char *pcVar5;
  int *piVar6;
  long lVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined4 uVar10;
  int iVar11;
  int iVar12;
  char *pcVar13;
  long lVar14;
  long lVar15;
  undefined8 uVar16;
  int *piVar17;
  int *piVar18;
  long *plVar19;
  long lVar20;
  ulong uVar21;
  uint uVar22;
  int *piVar23;
  undefined4 *puVar24;
  long extraout_RDX;
  long *plVar25;
  long lVar26;
  long lVar27;
  long **pplVar28;
  undefined8 *puVar29;
  uint uVar30;
  undefined1 *puVar31;
  long in_FS_OFFSET;
  byte bVar32;
  undefined4 *local_f8;
  long local_d8;
  int local_c4;
  undefined1 local_85;
  long *local_78;
  code *pcStack_70;
  code *local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined4 *local_50;
  long local_40;
  
  bVar32 = 0;
  lVar3 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar10 = 0;
  if (((*(byte *)(lVar3 + 0x5c) & 1) != 0) || (*(long *)(param_2 + 0x70) != 0)) goto LAB_00438a98;
  lVar27 = (long)param_3;
  piVar4 = *(int **)(param_2 + 0x28);
  pcVar5 = *(char **)(piVar4 + lVar27 * 0x1c + 0xc);
  if (*(long *)(pcVar5 + 0x70) != 0) goto LAB_00438a98;
  piVar6 = *(int **)(pcVar5 + 0x28);
  if (*(long *)(pcVar5 + 0x60) == 0) {
    iVar11 = *piVar6;
    uVar22 = *(uint *)(param_2 + 4);
    uVar10 = 0;
    if (iVar11 == 0) goto LAB_00438a98;
    uVar30 = *(uint *)(pcVar5 + 4);
    if ((uVar30 & 1) == 0) {
      piVar23 = *(int **)(param_2 + 0x48);
      if (piVar23 == (int *)0x0) {
        if ((param_4 != 0) && (piVar23 = (int *)0x0, *(long *)(pcVar5 + 0x48) != 0)) {
          uVar10 = 0;
          goto LAB_00438a98;
        }
      }
      else if (*(long *)(pcVar5 + 0x48) != 0) {
        uVar10 = 0;
        goto LAB_00438a98;
      }
LAB_00438b63:
      if ((uVar30 & 0x2000) == 0) {
        if ((*(byte *)(piVar4 + lVar27 * 0x1c + 0x11) & 0x20) == 0) {
          local_c4 = 0;
        }
        else {
          if ((((1 < iVar11) || ((param_4 & 1) != 0)) ||
              (*(char *)(*(long *)(piVar6 + 10) + 0x3f) == '\x01')) || ((uVar22 & 1) != 0))
          goto LAB_00438b50;
          local_c4 = 1;
        }
        lVar26 = param_1[0x2a];
        iVar11 = piVar4[lVar27 * 0x1c + 0x12];
        local_f8 = *(undefined4 **)(pcVar5 + 0x50);
        if (local_f8 == (undefined4 *)0x0) {
LAB_00438cbc:
          param_1[0x2a] = *(long *)(piVar4 + lVar27 * 0x1c + 6);
          sqlite3AuthCheck(param_1,0x15,0,0);
          lVar15 = *(long *)(piVar4 + lVar27 * 0x1c + 4);
          lVar7 = *(long *)(piVar4 + lVar27 * 0x1c + 0xc);
          param_1[0x2a] = lVar26;
          if (lVar15 != 0) {
            sqlite3DbFreeNN();
          }
          if (*(long *)(piVar4 + lVar27 * 0x1c + 6) != 0) {
            sqlite3DbFreeNN();
          }
          if (*(long *)(piVar4 + lVar27 * 0x1c + 8) != 0) {
            sqlite3DbFreeNN();
          }
          *(undefined1 (*) [16])(piVar4 + lVar27 * 0x1c + 4) = (undefined1  [16])0x0;
          (piVar4 + lVar27 * 0x1c + 8)[0] = 0;
          (piVar4 + lVar27 * 0x1c + 8)[1] = 0;
          (piVar4 + lVar27 * 0x1c + 0xc)[0] = 0;
          (piVar4 + lVar27 * 0x1c + 0xc)[1] = 0;
          for (lVar26 = *(long *)(pcVar5 + 0x50); lVar26 != 0; lVar26 = *(long *)(lVar26 + 0x50)) {
            lVar15 = *(long *)(param_2 + 0x50);
            uVar16 = *(undefined8 *)(param_2 + 0x48);
            uVar8 = *(undefined8 *)(param_2 + 0x60);
            uVar9 = *(undefined8 *)(piVar4 + lVar27 * 0x1c + 10);
            (piVar4 + lVar27 * 0x1c + 10)[0] = 0;
            (piVar4 + lVar27 * 0x1c + 10)[1] = 0;
            *(undefined8 *)(param_2 + 0x60) = 0;
            *(undefined1 (*) [16])(param_2 + 0x48) = (undefined1  [16])0x0;
            lVar14 = sqlite3SelectDup(lVar3,param_2,0);
            *(undefined8 *)(param_2 + 0x60) = uVar8;
            *(undefined8 *)(param_2 + 0x48) = uVar16;
            *param_2 = 0x86;
            *(undefined8 *)(piVar4 + lVar27 * 0x1c + 10) = uVar9;
            if (lVar14 == 0) {
              lVar14 = lVar15;
            }
            else {
              iVar12 = *(int *)((long)param_1 + 0x84) + 1;
              *(int *)((long)param_1 + 0x84) = iVar12;
              *(int *)(lVar14 + 0x10) = iVar12;
              if ((local_f8 != (undefined4 *)0x0) && (*(char *)(lVar3 + 99) == '\0')) {
                srclistRenumberCursors(param_1,local_f8,*(undefined8 *)(lVar14 + 0x28),param_3);
                pplVar28 = &local_78;
                for (lVar20 = 10; lVar20 != 0; lVar20 = lVar20 + -1) {
                  *(undefined4 *)pplVar28 = 0;
                  pplVar28 = (long **)((long)pplVar28 + (ulong)bVar32 * -8 + 4);
                }
                local_50 = local_f8;
                pcStack_70 = renumberCursorsCb;
                local_68 = sqlite3SelectWalkNoop;
                sqlite3WalkSelect(&local_78,lVar14);
              }
              *(long *)(lVar14 + 0x50) = lVar15;
              if (lVar15 != 0) {
                *(long *)(lVar15 + 0x58) = lVar14;
              }
              *(undefined1 **)(lVar14 + 0x58) = param_2;
            }
            *(long *)(param_2 + 0x50) = lVar14;
          }
          if (local_f8 != (undefined4 *)0x0) {
            sqlite3DbFreeNN(lVar3,local_f8);
          }
          if (*(char *)(lVar3 + 99) == '\0') {
            lVar26 = *(long *)(piVar4 + lVar27 * 0x1c + 10);
            if (lVar26 != 0) {
              if (*(int *)(lVar26 + 0x2c) == 1) {
                plVar25 = (long *)param_1[0x14];
                if ((long *)param_1[0x14] == (long *)0x0) {
                  plVar25 = param_1;
                }
                if (*plVar25 == 0) {
                  plVar19 = (long *)sqlite3Malloc();
                }
                else {
                  plVar19 = (long *)sqlite3DbMallocRawNN(*plVar25,0x18);
                }
                if (plVar19 == (long *)0x0) {
                  sqlite3DeleteTable(*plVar25,lVar26);
                }
                else {
                  *plVar19 = plVar25[0x30];
                  plVar25[0x30] = (long)plVar19;
                  plVar19[1] = lVar26;
                  plVar19[2] = (long)sqlite3DeleteTable;
                }
              }
              else {
                *(int *)(lVar26 + 0x2c) = *(int *)(lVar26 + 0x2c) + -1;
              }
              (piVar4 + lVar27 * 0x1c + 10)[0] = 0;
              (piVar4 + lVar27 * 0x1c + 10)[1] = 0;
            }
            lVar15 = lVar27 * 0x70;
            iVar12 = -1;
            lVar26 = lVar7;
            puVar31 = param_2;
            do {
              piVar6 = *(int **)(lVar26 + 0x28);
              local_d8 = *(long *)(puVar31 + 0x28);
              local_85 = 0;
              iVar1 = *piVar6;
              if (param_2 == puVar31) {
                local_85 = (undefined1)piVar4[lVar27 * 0x1c + 0x11];
              }
              if (iVar1 < 2) {
                if (iVar1 == 1) goto LAB_004390c0;
              }
              else {
                local_d8 = sqlite3SrcListEnlarge(param_1,local_d8,iVar1 + -1,param_3 + 1);
                if (local_d8 == 0) break;
                *(long *)(puVar31 + 0x28) = local_d8;
LAB_004390c0:
                piVar6 = piVar6 + 2;
                piVar23 = piVar6;
                lVar14 = local_d8 + lVar15;
                do {
                  if (*(long *)(lVar14 + 0x58) != 0) {
                    sqlite3IdListDelete_part_0(lVar3);
                  }
                  uVar16 = *(undefined8 *)(piVar23 + 2);
                  piVar17 = piVar23 + 0x1c;
                  *(undefined8 *)(lVar14 + 8) = *(undefined8 *)piVar23;
                  *(undefined8 *)(lVar14 + 0x10) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 6);
                  *(undefined8 *)(lVar14 + 0x18) = *(undefined8 *)(piVar23 + 4);
                  *(undefined8 *)(lVar14 + 0x20) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 10);
                  *(undefined8 *)(lVar14 + 0x28) = *(undefined8 *)(piVar23 + 8);
                  *(undefined8 *)(lVar14 + 0x30) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 0xe);
                  *(undefined8 *)(lVar14 + 0x38) = *(undefined8 *)(piVar23 + 0xc);
                  *(undefined8 *)(lVar14 + 0x40) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 0x12);
                  *(undefined8 *)(lVar14 + 0x48) = *(undefined8 *)(piVar23 + 0x10);
                  *(undefined8 *)(lVar14 + 0x50) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 0x16);
                  *(undefined8 *)(lVar14 + 0x58) = *(undefined8 *)(piVar23 + 0x14);
                  *(undefined8 *)(lVar14 + 0x60) = uVar16;
                  uVar16 = *(undefined8 *)(piVar23 + 0x1a);
                  *(undefined8 *)(lVar14 + 0x68) = *(undefined8 *)(piVar23 + 0x18);
                  *(undefined8 *)(lVar14 + 0x70) = uVar16;
                  iVar12 = piVar23[0x10];
                  piVar23[0] = 0;
                  piVar23[1] = 0;
                  piVar23[0x1a] = 0;
                  piVar23[0x1b] = 0;
                  puVar29 = (undefined8 *)((ulong)(piVar23 + 2) & 0xfffffffffffffff8);
                  for (uVar21 = (ulong)(((int)piVar23 -
                                        (int)(undefined8 *)
                                             ((ulong)(piVar23 + 2) & 0xfffffffffffffff8)) + 0x70U >>
                                       3); uVar21 != 0; uVar21 = uVar21 - 1) {
                    *puVar29 = 0;
                    puVar29 = puVar29 + (ulong)bVar32 * -2 + 1;
                  }
                  piVar23 = piVar17;
                  lVar14 = lVar14 + 0x70;
                } while (piVar17 != piVar6 + (long)iVar1 * 0x1c);
              }
              *(undefined1 *)(local_d8 + 0x44 + lVar15) = local_85;
              piVar6 = *(int **)(lVar26 + 0x48);
              if ((piVar6 != (int *)0x0) && ((puVar31[6] & 0x40) == 0)) {
                iVar2 = *piVar6;
                if (0 < iVar2) {
                  piVar23 = piVar6 + 7;
                  piVar17 = piVar23;
                  if (((long)iVar2 * 0x18 & 8U) != 0) {
                    *(undefined2 *)(piVar6 + 7) = 0;
                    piVar17 = piVar6 + 0xd;
                    if (piVar6 + 0xd == piVar23 + (long)iVar2 * 6) goto LAB_0043943a;
                  }
                  do {
                    piVar18 = piVar17 + 0xc;
                    *(undefined2 *)piVar17 = 0;
                    *(undefined2 *)(piVar17 + 6) = 0;
                    piVar17 = piVar18;
                  } while (piVar18 != piVar23 + (long)iVar2 * 6);
                }
LAB_0043943a:
                *(int **)(puVar31 + 0x48) = piVar6;
                *(undefined8 *)(lVar26 + 0x48) = 0;
              }
              lVar14 = *(long *)(lVar26 + 0x30);
              *(undefined8 *)(lVar26 + 0x30) = 0;
              if (local_c4 == 1) {
                sqlite3SetJoinExpr(lVar14,iVar12);
                lVar14 = extraout_RDX;
              }
              if (lVar14 != 0) {
                if (*(long *)(puVar31 + 0x30) == 0) {
                  *(long *)(puVar31 + 0x30) = lVar14;
                }
                else {
                  uVar16 = sqlite3PExpr(param_1,0x2c);
                  *(undefined8 *)(puVar31 + 0x30) = uVar16;
                }
              }
              if (*(char *)(lVar3 + 99) == '\0') {
                pcStack_70 = (code *)CONCAT44(iVar12,iVar11);
                local_68 = (code *)CONCAT44(local_68._4_4_,local_c4);
                uStack_60 = *(undefined8 *)(lVar26 + 0x20);
                local_78 = param_1;
                substSelect_part_0(&local_78,puVar31,0);
              }
              *(uint *)(puVar31 + 4) = *(uint *)(puVar31 + 4) | *(uint *)(lVar26 + 4) & 0x100;
              if (*(long *)(lVar26 + 0x60) != 0) {
                *(long *)(puVar31 + 0x60) = *(long *)(lVar26 + 0x60);
                *(undefined8 *)(lVar26 + 0x60) = 0;
              }
              if (0 < iVar1) {
                puVar24 = (undefined4 *)(local_d8 + 8 + lVar15);
                do {
                  if (*(long *)(puVar24 + 8) != 0) {
                    local_58 = 0;
                    pcStack_70 = recomputeColumnsUsedExpr;
                    local_68 = sqlite3SelectWalkNoop;
                    *(undefined8 *)(puVar24 + 0x16) = 0;
                    local_50 = puVar24;
                    sqlite3WalkSelect(&local_78,puVar31);
                  }
                  puVar24 = puVar24 + 0x1c;
                } while ((undefined4 *)(local_d8 + 8 + (iVar1 + lVar27) * 0x70) != puVar24);
              }
              puVar31 = *(undefined1 **)(puVar31 + 0x50);
              lVar26 = *(long *)(lVar26 + 0x50);
            } while (puVar31 != (undefined1 *)0x0);
            puVar29 = &uStack_60;
            for (lVar27 = 6; lVar27 != 0; lVar27 = lVar27 + -1) {
              *(undefined4 *)puVar29 = 0;
              puVar29 = (undefined8 *)((long)puVar29 + (ulong)bVar32 * -8 + 4);
            }
            pcStack_70 = agginfoPersistExprCb;
            local_68 = sqlite3SelectWalkNoop;
            local_78 = param_1;
            sqlite3WalkSelect(&local_78,lVar7);
            if (lVar7 != 0) {
              clearSelect(lVar3,lVar7,1);
            }
          }
          else {
            *(long *)(piVar4 + lVar27 * 0x1c + 0xc) = lVar7;
          }
          uVar10 = 1;
          goto LAB_00438a98;
        }
        uVar10 = 0;
        if (*(long *)(pcVar5 + 0x48) != 0) goto LAB_00438a98;
        if ((((param_4 | uVar22) & 1) == 0) && (local_c4 == 0)) {
          for (pcVar13 = pcVar5; pcVar13 != (char *)0x0; pcVar13 = *(char **)(pcVar13 + 0x50)) {
            if (((((pcVar13[4] & 9U) != 0) ||
                 ((*(char **)(pcVar13 + 0x50) != (char *)0x0 && (*pcVar13 != -0x7a)))) ||
                (**(int **)(pcVar13 + 0x28) < 1)) || (*(long *)(pcVar13 + 0x70) != 0))
            goto LAB_00438b50;
          }
          if (piVar23 == (int *)0x0) {
LAB_00438c54:
            if ((uVar22 & 0x2000) == 0) {
              local_f8 = (undefined4 *)0x0;
              if (1 < *piVar4) {
                uVar10 = 0;
                if (500 < *(int *)((long)param_1 + 0x84)) goto LAB_00438a98;
                local_f8 = (undefined4 *)
                           sqlite3DbMallocZero(lVar3,(long)*(int *)((long)param_1 + 0x34) * 4 + 4);
                if (local_f8 != (undefined4 *)0x0) {
                  *local_f8 = *(undefined4 *)((long)param_1 + 0x34);
                }
              }
              goto LAB_00438cbc;
            }
          }
          else {
            lVar15 = 0;
            do {
              if (*piVar23 <= (int)lVar15) goto LAB_00438c54;
              lVar15 = lVar15 + 1;
            } while ((short)piVar23[lVar15 * 6 + 1] != 0);
          }
        }
      }
    }
  }
  else {
    if (((*(long *)(param_2 + 0x60) != 0) || (*(long *)(*(long *)(pcVar5 + 0x60) + 0x18) != 0)) ||
       (uVar22 = *(uint *)(param_2 + 4), (uVar22 & 0x100) != 0)) goto LAB_00438a98;
    iVar11 = *piVar6;
    uVar10 = 0;
    if (iVar11 == 0) goto LAB_00438a98;
    uVar30 = *(uint *)(pcVar5 + 4);
    if (((((uVar30 & 1) == 0) && (*piVar4 < 2)) &&
        (((param_4 & 1) == 0 &&
         ((piVar23 = *(int **)(param_2 + 0x48), piVar23 == (int *)0x0 ||
          (*(long *)(pcVar5 + 0x48) == 0)))))) &&
       ((*(long *)(param_2 + 0x30) == 0 && ((uVar22 & 1) == 0)))) goto LAB_00438b63;
  }
LAB_00438b50:
  uVar10 = 0;
LAB_00438a98:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar10;
}

