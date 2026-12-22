
int sqlite3_backup_step(long *param_1,int param_2)

{
  long lVar1;
  undefined8 uVar2;
  uint uVar3;
  long *plVar4;
  long *plVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  uint uVar9;
  long *plVar10;
  long lVar11;
  undefined8 *puVar12;
  uint uVar13;
  long lVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  long in_FS_OFFSET;
  bool bVar18;
  int local_5c;
  int local_50;
  int local_4c;
  long local_48;
  long local_40;
  
  iVar17 = (int)param_1[6];
  plVar5 = (long *)param_1[5];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar4 = (long *)plVar5[1];
  plVar4[1] = *plVar5;
  if (1 < iVar17 - 5U && iVar17 != 0) goto LAB_004611c6;
  puVar12 = (undefined8 *)param_1[1];
  lVar1 = *plVar4;
  plVar10 = (long *)puVar12[1];
  lVar11 = *plVar10;
  if ((*param_1 == 0) || (*(char *)((long)plVar4 + 0x24) != '\x02')) {
    if ((char)plVar5[2] == '\0') {
      iVar17 = sqlite3BtreeBeginTrans(plVar5,0,0);
      plVar5 = (long *)param_1[5];
      puVar12 = (undefined8 *)param_1[1];
      plVar4 = (long *)plVar5[1];
      plVar10 = (long *)puVar12[1];
      if (iVar17 == 0 && *(int *)((long)param_1 + 0x14) == 0) {
        local_5c = 1;
        goto LAB_004611f8;
      }
      lVar6 = *plVar10;
      if (iVar17 == 0) {
        local_5c = 1;
        goto LAB_00461074;
      }
      local_4c = *(int *)((long)plVar10 + 0x34);
      local_50 = *(int *)((long)plVar4 + 0x34);
      local_5c = 1;
      bVar18 = *(char *)(lVar6 + 9) == '\x05';
      uVar13 = *(uint *)(plVar4 + 8);
      if (param_2 != 0) goto LAB_004610b5;
      if (iVar17 == 0x65) goto LAB_00461394;
LAB_004614c4:
      if ((char)plVar5[2] == '\x02') {
LAB_00461561:
        sqlite3BtreeCommitPhaseOne_part_0(plVar5,0);
        plVar5 = (long *)param_1[5];
      }
      sqlite3BtreeCommitPhaseTwo(plVar5,0);
    }
    else {
      local_5c = *(int *)((long)param_1 + 0x14);
      if (local_5c != 0) {
        local_5c = 0;
        lVar6 = lVar11;
        goto LAB_00461074;
      }
LAB_004611f8:
      iVar17 = sqlite3BtreeSetPageSize_isra_0
                         (*puVar12,plVar10,*(undefined4 *)((long)plVar4 + 0x34),0,0);
      lVar6 = param_1[1];
      if (iVar17 == 7) {
        iVar17 = 7;
        if (param_2 != 0) {
          local_50 = *(int *)(*(long *)(param_1[5] + 8) + 0x34);
          uVar13 = *(uint *)(*(long *)(param_1[5] + 8) + 0x40);
          local_4c = *(int *)((long)*(long **)(lVar6 + 8) + 0x34);
          bVar18 = *(char *)(**(long **)(lVar6 + 8) + 9) == '\x05';
          goto LAB_004610b5;
        }
        if (local_5c == 0) goto LAB_004611c2;
LAB_004614c0:
        plVar5 = (long *)param_1[5];
        goto LAB_004614c4;
      }
      if (*(int *)((long)param_1 + 0x14) != 0) {
        plVar10 = *(long **)(lVar6 + 8);
        plVar5 = (long *)param_1[5];
        lVar6 = *plVar10;
        plVar4 = (long *)plVar5[1];
LAB_00461074:
        local_50 = *(int *)((long)plVar4 + 0x34);
        local_4c = *(int *)((long)plVar10 + 0x34);
        uVar13 = *(uint *)(plVar4 + 8);
        if (*(char *)(lVar6 + 9) != '\x05') {
          iVar17 = 0;
          bVar18 = false;
          if (param_2 != 0) goto LAB_004610b5;
LAB_0046117c:
          *(ulong *)((long)param_1 + 0x34) = CONCAT44(uVar13,(uVar13 - *(uint *)(param_1 + 3)) + 1);
          if (*(uint *)(param_1 + 3) <= uVar13) {
            if (*(int *)((long)param_1 + 0x3c) == 0) {
              lVar11 = param_1[5];
              lVar1 = **(long **)(lVar11 + 8);
              param_1[8] = *(long *)(lVar1 + 0x70);
              *(long **)(lVar1 + 0x70) = param_1;
              *(undefined4 *)((long)param_1 + 0x3c) = 1;
              if (local_5c != 0) {
                if (*(char *)(lVar11 + 0x10) != '\x02') goto LAB_0046154f;
LAB_00461616:
                sqlite3BtreeCommitPhaseOne_part_0(lVar11,0);
                sqlite3BtreeCommitPhaseTwo(param_1[5],0);
              }
            }
            else if (local_5c != 0) {
              lVar11 = param_1[5];
              if (*(char *)(lVar11 + 0x10) == '\x02') goto LAB_00461616;
LAB_0046154f:
              sqlite3BtreeCommitPhaseTwo(lVar11,0);
            }
            iVar17 = 0;
            goto LAB_004611c2;
          }
          goto LAB_00461390;
        }
        if (param_2 != 0) {
          bVar18 = true;
          iVar17 = (uint)(local_4c != local_50) * 8;
LAB_004610b5:
          uVar16 = *(uint *)(param_1 + 3);
          iVar15 = 0;
          do {
            if (uVar13 < uVar16) break;
            if (iVar17 != 0) goto LAB_00461363;
            iVar17 = 0;
            if (sqlite3PendingByte / *(uint *)(*(long *)(param_1[5] + 8) + 0x34) + 1 != uVar16) {
              iVar17 = (**(code **)(lVar1 + 0x108))(lVar1,uVar16,&local_48,2);
              if ((iVar17 == 0) &&
                 (iVar17 = backupOnePage(param_1,uVar16,*(undefined8 *)(local_48 + 8),0),
                 local_48 != 0)) {
                sqlite3PagerUnrefNotNull();
              }
              uVar16 = *(uint *)(param_1 + 3);
            }
            uVar16 = uVar16 + 1;
            iVar15 = iVar15 + 1;
            *(uint *)(param_1 + 3) = uVar16;
          } while (param_2 != iVar15);
          if (iVar17 != 0) goto LAB_00461363;
          goto LAB_0046117c;
        }
        if (local_4c == local_50) {
          bVar18 = true;
          goto LAB_0046117c;
        }
        if (local_5c == 0) {
LAB_00461878:
          iVar17 = 8;
          goto LAB_004611c2;
        }
        if ((char)plVar5[2] != '\x02') {
          sqlite3BtreeCommitPhaseTwo(plVar5,0);
          goto LAB_00461878;
        }
        iVar17 = 8;
        goto LAB_00461561;
      }
      iVar17 = sqlite3BtreeBeginTrans(lVar6,2,param_1 + 2);
      plVar5 = (long *)param_1[5];
      plVar10 = *(long **)(param_1[1] + 8);
      plVar4 = (long *)plVar5[1];
      lVar6 = *plVar10;
      if (iVar17 == 0) {
        *(undefined4 *)((long)param_1 + 0x14) = 1;
        goto LAB_00461074;
      }
      bVar18 = *(char *)(lVar6 + 9) == '\x05';
      local_50 = *(int *)((long)plVar4 + 0x34);
      local_4c = *(int *)((long)plVar10 + 0x34);
      uVar13 = *(uint *)(plVar4 + 8);
      if (param_2 != 0) goto LAB_004610b5;
LAB_00461363:
      if (iVar17 == 0x65) {
LAB_00461390:
        puVar12 = (undefined8 *)param_1[1];
LAB_00461394:
        if (uVar13 == 0) {
          lVar6 = puVar12[1];
          uVar2 = *puVar12;
          *(undefined4 *)(lVar6 + 0x40) = 0;
          *(undefined8 *)(lVar6 + 8) = uVar2;
          iVar17 = newDatabase();
          if ((iVar17 != 0) && (iVar17 != 0x65)) goto LAB_00461369;
          puVar12 = (undefined8 *)param_1[1];
          uVar13 = 1;
        }
        lVar6 = puVar12[1];
        lVar8 = param_1[2];
        *(undefined8 *)(lVar6 + 8) = *puVar12;
        lVar6 = *(long *)(lVar6 + 0x18);
        lVar7 = *(long *)(lVar6 + 0x50);
        iVar17 = sqlite3PagerWrite(*(undefined8 *)(lVar6 + 0x70));
        if (iVar17 == 0) {
          uVar16 = (int)lVar8 + 1;
          *(uint *)(lVar7 + 0x28) =
               uVar16 >> 0x18 | (uVar16 & 0xff0000) >> 8 | (uVar16 & 0xff00) << 8 |
               uVar16 * 0x1000000;
          if (*param_1 != 0) {
            sqlite3ResetAllSchemasOfConnection();
          }
          if ((!bVar18) || (iVar17 = sqlite3BtreeSetVersion(param_1[1],2), iVar17 == 0)) {
            if (local_50 < local_4c) {
              uVar9 = (int)((uVar13 - 1) + local_4c / local_50) / (local_4c / local_50);
              uVar3 = sqlite3PendingByte / *(uint *)(*(long *)(param_1[1] + 8) + 0x34);
              plVar4 = *(long **)(lVar11 + 0x48);
              uVar16 = *(uint *)(lVar11 + 0x20);
              if (uVar3 + 1 != uVar9) {
                uVar3 = uVar9;
              }
              while (uVar3 <= uVar16) {
                uVar9 = sqlite3PendingByte / *(uint *)(*(long *)(param_1[1] + 8) + 0x34);
                if (uVar9 + 1 == uVar3) {
                  uVar3 = uVar9 + 2;
                }
                else {
                  iVar17 = (**(code **)(lVar11 + 0x108))(lVar11,uVar3,&local_48,0);
                  if (iVar17 != 0) goto LAB_00461369;
                  iVar17 = sqlite3PagerWrite(local_48);
                  if (local_48 != 0) {
                    sqlite3PagerUnrefNotNull();
                  }
                  if (iVar17 != 0) goto LAB_00461369;
                  uVar3 = uVar3 + 1;
                }
              }
              iVar17 = *(int *)(lVar11 + 0x30);
              if (iVar17 == 0) {
                if ((DAT_004d92f0 == (code *)0x0) || (iVar17 = (*DAT_004d92f0)(400), iVar17 == 0)) {
                  lVar8 = (long)local_50;
                  lVar7 = (int)uVar13 * lVar8;
                  iVar17 = sqlite3PagerCommitPhaseOne_part_0(lVar11,0,1);
                  lVar6 = (long)(int)(local_4c + sqlite3PendingByte);
                  if (lVar7 < (int)(local_4c + sqlite3PendingByte)) {
                    lVar6 = lVar7;
                  }
                  lVar14 = (long)(int)(sqlite3PendingByte + local_50);
                  if (lVar14 < lVar6) {
                    if (iVar17 != 0) goto LAB_00461369;
                    do {
                      local_48 = 0;
                      iVar17 = (**(code **)(lVar1 + 0x108))
                                         (lVar1,(int)(lVar14 / lVar8) + 1,&local_48,0);
                      if (iVar17 != 0) {
                        if (local_48 == 0) goto LAB_00461369;
                        sqlite3PagerUnrefNotNull();
                        break;
                      }
                      iVar17 = (**(code **)(*plVar4 + 0x18))
                                         (plVar4,*(undefined8 *)(local_48 + 8),local_50);
                      if (local_48 != 0) {
                        sqlite3PagerUnrefNotNull();
                      }
                      lVar14 = lVar14 + lVar8;
                      if (iVar17 != 0) goto LAB_00461369;
                    } while (lVar14 < lVar6);
                  }
                  if (((iVar17 == 0) &&
                      (iVar17 = (**(code **)(*plVar4 + 0x30))(plVar4,&local_48), iVar17 == 0)) &&
                     ((local_48 <= lVar7 ||
                      (iVar17 = (**(code **)(*plVar4 + 0x20))(plVar4), iVar17 == 0)))) {
                    iVar17 = sqlite3PagerSync(lVar11,0);
                    goto LAB_0046167a;
                  }
                }
                else {
                  iVar17 = 10;
                }
              }
            }
            else {
              iVar17 = *(int *)(lVar11 + 0x30);
              *(uint *)(lVar11 + 0x20) = (local_50 / local_4c) * uVar13;
              if (iVar17 == 0) {
                if ((DAT_004d92f0 != (code *)0x0) && (iVar17 = (*DAT_004d92f0)(400), iVar17 != 0)) {
                  iVar17 = 10;
                  if (local_5c != 0) {
                    lVar1 = param_1[5];
                    if (*(char *)(lVar1 + 0x10) == '\x02') {
                      sqlite3BtreeCommitPhaseOne_part_0(lVar1,0);
                      sqlite3BtreeCommitPhaseTwo(param_1[5],0);
                    }
                    else {
                      sqlite3BtreeCommitPhaseTwo(lVar1,0);
                    }
                    iVar17 = 10;
                  }
                  goto LAB_004611c2;
                }
                iVar17 = sqlite3PagerCommitPhaseOne_part_0(lVar11,0,0);
LAB_0046167a:
                if ((iVar17 == 0) &&
                   (iVar17 = sqlite3BtreeCommitPhaseTwo(param_1[1],0), iVar17 == 0)) {
                  iVar17 = 0x65;
                  if (local_5c != 0) {
                    lVar1 = param_1[5];
                    if (*(char *)(lVar1 + 0x10) == '\x02') {
                      sqlite3BtreeCommitPhaseOne_part_0(lVar1,0);
                      sqlite3BtreeCommitPhaseTwo(param_1[5],0);
                    }
                    else {
                      sqlite3BtreeCommitPhaseTwo(lVar1,0);
                    }
                    iVar17 = 0x65;
                  }
                  goto LAB_004611c2;
                }
              }
            }
          }
        }
      }
LAB_00461369:
      if (local_5c != 0) goto LAB_004614c0;
    }
    if (iVar17 == 0xc0a) {
      iVar17 = 7;
    }
  }
  else {
    if (param_2 != 0) {
      local_4c = *(int *)((long)plVar10 + 0x34);
      local_50 = *(int *)((long)plVar4 + 0x34);
      iVar17 = 5;
      local_5c = 0;
      uVar13 = *(uint *)(plVar4 + 8);
      bVar18 = *(char *)(lVar11 + 9) == '\x05';
      goto LAB_004610b5;
    }
    iVar17 = 5;
  }
LAB_004611c2:
  *(int *)(param_1 + 6) = iVar17;
LAB_004611c6:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar17;
}

