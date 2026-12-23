
uint sqlite3_backup_step(long *param_1,int param_2)

{
  int iVar1;
  int iVar2;
  char cVar3;
  int iVar4;
  uint uVar5;
  bool bVar6;
  bool bVar7;
  uint uVar8;
  uint uVar9;
  long *plVar10;
  int iVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  long lVar18;
  uint uVar19;
  long *plVar20;
  long local_68;
  
  plVar10 = (long *)param_1[5];
  plVar20 = (long *)plVar10[1];
  plVar20[1] = *plVar10;
  uVar9 = *(uint *)(param_1 + 6);
  if (6 < uVar9) {
    return uVar9;
  }
  if ((1 << (ulong)(uVar9 & 0x1f) & 0x61U) == 0) {
    return uVar9;
  }
  lVar15 = *plVar20;
  lVar12 = **(long **)(param_1[1] + 8);
  if ((*param_1 == 0) || (*(char *)((long)plVar20 + 0x24) != '\x02')) {
    bVar6 = (char)plVar10[2] != '\0';
    if ((char)plVar10[2] == '\0') {
      uVar9 = sqlite3BtreeBeginTrans(plVar10,0,0);
    }
    else {
      uVar9 = 0;
    }
    iVar2 = *(int *)((long)param_1 + 0x14);
    if (iVar2 == 0 && uVar9 == 0) {
      uVar9 = sqlite3BtreeSetPageSize
                        (param_1[1],*(undefined4 *)(*(long *)(param_1[5] + 8) + 0x34),0,0);
      if (uVar9 != 7) {
        iVar2 = *(int *)((long)param_1 + 0x14);
        goto LAB_01038e68;
      }
    }
    else if (uVar9 == 0) {
LAB_01038e68:
      if (iVar2 == 0) {
        uVar9 = sqlite3BtreeBeginTrans(param_1[1],2,param_1 + 2);
        if (uVar9 == 0) {
          *(undefined4 *)((long)param_1 + 0x14) = 1;
        }
      }
      else {
        uVar9 = 0;
      }
    }
  }
  else {
    uVar9 = 5;
    bVar6 = true;
  }
  iVar4 = *(int *)(*(long *)(param_1[5] + 8) + 0x34);
  lVar16 = (long)iVar4;
  iVar2 = *(int *)((long)*(long **)(param_1[1] + 8) + 0x34);
  uVar19 = *(uint *)(*(long *)(param_1[5] + 8) + 0x40);
  cVar3 = *(char *)(**(long **)(param_1[1] + 8) + 9);
  uVar8 = 0;
  if (iVar4 != iVar2) {
    uVar8 = 8;
  }
  if (cVar3 != '\x05' || uVar9 != 0) {
    uVar8 = uVar9;
  }
  if (param_2 != 0) {
    uVar9 = *(uint *)(param_1 + 3);
    iVar1 = 1;
    do {
      iVar11 = iVar1;
      if ((uVar19 < uVar9) || (uVar8 != 0)) break;
      uVar8 = *(uint *)(*(long *)(param_1[5] + 8) + 0x34);
      uVar5 = 0;
      if (uVar8 != 0) {
        uVar5 = sqlite3PendingByte / uVar8;
      }
      if (uVar9 == uVar5 + 1) {
        uVar8 = 0;
      }
      else {
        uVar8 = (**(code **)(lVar15 + 0x108))(lVar15,uVar9,&local_68,2);
        if ((uVar8 == 0) &&
           (uVar8 = backupOnePage(param_1,uVar9,*(undefined8 *)(local_68 + 8),0), local_68 != 0)) {
          if ((*(ushort *)(local_68 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease(local_68);
          }
          else {
            lVar18 = *(long *)(local_68 + 0x28);
            *(int *)(lVar18 + 0x98) = *(int *)(lVar18 + 0x98) + -1;
            *(undefined8 *)(local_68 + 0x20) = *(undefined8 *)(lVar18 + 0xa8);
            *(long *)(lVar18 + 0xa8) = local_68;
            (**(code **)(**(long **)(lVar18 + 0x48) + 0x90))
                      (*(long **)(lVar18 + 0x48),
                       *(long *)(lVar18 + 0xc0) * (ulong)(*(int *)(local_68 + 0x30) - 1),
                       *(undefined8 *)(local_68 + 8));
          }
        }
        uVar9 = *(uint *)(param_1 + 3);
      }
      uVar9 = uVar9 + 1;
      iVar1 = iVar11 + 1;
      *(uint *)(param_1 + 3) = uVar9;
    } while ((param_2 < 0) || (iVar11 < param_2));
  }
  if (uVar8 != 0x65) {
    if (uVar8 != 0) goto LAB_01039388;
    *(uint *)((long)param_1 + 0x34) = (uVar19 - *(uint *)(param_1 + 3)) + 1;
    *(uint *)(param_1 + 7) = uVar19;
    if (*(uint *)(param_1 + 3) <= uVar19) {
      if (*(int *)((long)param_1 + 0x3c) == 0) {
        uVar8 = 0;
        lVar12 = **(long **)(param_1[5] + 8);
        param_1[8] = *(long *)(lVar12 + 0x70);
        *(long **)(lVar12 + 0x70) = param_1;
        *(undefined4 *)((long)param_1 + 0x3c) = 1;
      }
      else {
        uVar8 = 0;
      }
      goto LAB_01039388;
    }
  }
  if (uVar19 == 0) {
    lVar18 = ((undefined8 *)param_1[1])[1];
    *(undefined8 *)(lVar18 + 8) = *(undefined8 *)param_1[1];
    *(undefined4 *)(lVar18 + 0x40) = 0;
    uVar8 = newDatabase();
    uVar19 = 1;
    if ((uVar8 != 0x65) && (uVar8 != 0)) goto LAB_01039388;
  }
  uVar8 = sqlite3BtreeUpdateMeta(param_1[1],1,(int)param_1[2] + 1);
  if (uVar8 != 0) goto LAB_01039388;
  if (*param_1 != 0) {
    sqlite3ResetAllSchemasOfConnection();
  }
  if ((cVar3 == '\x05') && (uVar8 = sqlite3BtreeSetVersion(param_1[1],2), uVar8 != 0))
  goto LAB_01039388;
  if (iVar4 < iVar2) {
    iVar1 = 0;
    if (iVar4 != 0) {
      iVar1 = iVar2 / iVar4;
    }
    lVar18 = (long)iVar4 * (long)(int)uVar19;
    uVar9 = *(uint *)(*(long *)(param_1[1] + 8) + 0x34);
    uVar8 = 0;
    if (uVar9 != 0) {
      uVar8 = sqlite3PendingByte / uVar9;
    }
    iVar11 = 0;
    if (iVar1 != 0) {
      iVar11 = (int)(uVar19 + iVar1 + -1) / iVar1;
    }
    uVar19 = *(uint *)(lVar12 + 0x20);
    plVar20 = *(long **)(lVar12 + 0x48);
    uVar9 = iVar11 - (uint)(iVar11 == uVar8 + 1);
    if (uVar19 < uVar9) {
LAB_010391a4:
      uVar8 = sqlite3PagerCommitPhaseOne(lVar12,0,1);
    }
    else {
      do {
        uVar8 = *(uint *)(*(long *)(param_1[1] + 8) + 0x34);
        uVar5 = 0;
        if (uVar8 != 0) {
          uVar5 = sqlite3PendingByte / uVar8;
        }
        if (uVar9 == uVar5 + 1) {
          uVar8 = 0;
        }
        else {
          uVar8 = (**(code **)(lVar12 + 0x108))(lVar12,uVar9,&local_68,0);
          if (uVar8 == 0) {
            lVar13 = *(long *)(local_68 + 0x28);
            if (((*(ushort *)(local_68 + 0x34) >> 2 & 1) == 0) ||
               (*(uint *)(lVar13 + 0x20) < *(uint *)(local_68 + 0x30))) {
              uVar8 = *(uint *)(lVar13 + 0x30);
              if (uVar8 == 0) {
                if (*(uint *)(lVar13 + 0xc0) < *(uint *)(lVar13 + 0xb8)) {
                  uVar8 = pagerWriteLargeSector();
                }
                else {
                  uVar8 = pager_write(local_68);
                }
              }
            }
            else if (*(int *)(lVar13 + 0x80) == 0) {
              uVar8 = 0;
            }
            else {
              uVar8 = subjournalPageIfRequired(local_68);
            }
            if (local_68 != 0) {
              if ((*(ushort *)(local_68 + 0x34) >> 5 & 1) == 0) {
                sqlite3PcacheRelease(local_68);
              }
              else {
                lVar13 = *(long *)(local_68 + 0x28);
                *(int *)(lVar13 + 0x98) = *(int *)(lVar13 + 0x98) + -1;
                *(undefined8 *)(local_68 + 0x20) = *(undefined8 *)(lVar13 + 0xa8);
                *(long *)(lVar13 + 0xa8) = local_68;
                (**(code **)(**(long **)(lVar13 + 0x48) + 0x90))
                          (*(long **)(lVar13 + 0x48),
                           *(long *)(lVar13 + 0xc0) * (ulong)(*(int *)(local_68 + 0x30) - 1),
                           *(undefined8 *)(local_68 + 8));
              }
            }
          }
        }
      } while ((uVar8 == 0) && (uVar9 = uVar9 + 1, uVar9 <= uVar19));
      if (uVar8 == 0) goto LAB_010391a4;
    }
    lVar13 = lVar18;
    if ((int)(sqlite3PendingByte + iVar2) <= lVar18) {
      lVar13 = (long)(int)(sqlite3PendingByte + iVar2);
    }
    bVar7 = uVar8 == 0;
    if ((uVar8 == 0) && (lVar17 = (long)(int)(sqlite3PendingByte + iVar4), lVar17 < lVar13)) {
      do {
        iVar2 = 0;
        if (lVar16 != 0) {
          iVar2 = (int)(lVar17 / lVar16);
        }
        local_68 = 0;
        uVar8 = (**(code **)(lVar15 + 0x108))(lVar15,iVar2 + 1,&local_68,0);
        if (uVar8 == 0) {
          uVar8 = (**(code **)(*plVar20 + 0x18))(plVar20,*(undefined8 *)(local_68 + 8),iVar4,lVar17)
          ;
        }
        if (local_68 != 0) {
          if ((*(ushort *)(local_68 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease(local_68);
          }
          else {
            lVar14 = *(long *)(local_68 + 0x28);
            *(int *)(lVar14 + 0x98) = *(int *)(lVar14 + 0x98) + -1;
            *(undefined8 *)(local_68 + 0x20) = *(undefined8 *)(lVar14 + 0xa8);
            *(long *)(lVar14 + 0xa8) = local_68;
            (**(code **)(**(long **)(lVar14 + 0x48) + 0x90))
                      (*(long **)(lVar14 + 0x48),
                       *(long *)(lVar14 + 0xc0) * (ulong)(*(int *)(local_68 + 0x30) - 1),
                       *(undefined8 *)(local_68 + 8));
          }
        }
        lVar17 = lVar17 + lVar16;
        bVar7 = uVar8 == 0;
      } while (bVar7 && lVar17 < lVar13);
    }
    if (((!bVar7) || (uVar8 = (**(code **)(*plVar20 + 0x30))(plVar20,&local_68), uVar8 != 0)) ||
       ((lVar18 < local_68 && (uVar8 = (**(code **)(*plVar20 + 0x20))(plVar20,lVar18), uVar8 != 0)))
       ) goto LAB_01039388;
    uVar8 = sqlite3PagerSync(lVar12,0);
  }
  else {
    iVar1 = 0;
    if (iVar2 != 0) {
      iVar1 = iVar4 / iVar2;
    }
    *(uint *)(lVar12 + 0x20) = iVar1 * uVar19;
    uVar8 = sqlite3PagerCommitPhaseOne(lVar12,0,0);
  }
  if (uVar8 == 0) {
    uVar9 = sqlite3BtreeCommitPhaseTwo(param_1[1],0);
    uVar8 = 0x65;
    if (uVar9 != 0) {
      uVar8 = uVar9;
    }
  }
LAB_01039388:
  if (!bVar6) {
    sqlite3BtreeCommitPhaseOne(param_1[5],0);
    sqlite3BtreeCommitPhaseTwo(param_1[5],0);
  }
  uVar9 = 7;
  if (uVar8 != 0xc0a) {
    uVar9 = uVar8;
  }
  *(uint *)(param_1 + 6) = uVar9;
  return uVar9;
}

