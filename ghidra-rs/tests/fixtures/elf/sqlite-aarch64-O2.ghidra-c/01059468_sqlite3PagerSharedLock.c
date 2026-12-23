
uint sqlite3PagerSharedLock(long *param_1)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  long *plVar5;
  byte bVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  ulong local_40;
  long lStack_38;
  int local_18;
  uint local_14;
  
  lVar8 = param_1[0x24];
  if (lVar8 == 0) {
    if (*(char *)((long)param_1 + 0x15) == '\0') {
      do {
        bVar6 = *(byte *)((long)param_1 + 0x16);
        if ((bVar6 != 5) && (bVar6 != 0)) {
          if (1 < bVar6) goto LAB_01059874;
LAB_010596b8:
          lVar8 = *param_1;
          lVar9 = *(long *)param_1[10];
          local_14 = 1;
          if ((lVar9 == 0) &&
             ((uVar2 = (**(code **)(lVar8 + 0x38))(lVar8,param_1[0x1b],0,&local_14), uVar2 != 0 ||
              (local_14 == 0)))) {
            if (uVar2 != 0) goto LAB_010595a8;
          }
          else {
            local_18 = 0;
            uVar2 = (**(code **)(*(long *)param_1[9] + 0x48))((long *)param_1[9],&local_18);
            if (uVar2 == 0 && local_18 == 0) {
              lVar7 = param_1[0x24];
              if (((lVar7 == 0) || (*(short *)(lVar7 + 0x3c) < 0)) ||
                 (uVar2 = *(uint *)(lVar7 + 0x5c), uVar2 == 0)) {
                lVar7 = *(long *)param_1[9];
                uVar2 = 0;
                if (lVar7 != 0) {
                  local_40 = 0;
                  uVar2 = (**(code **)(lVar7 + 0x30))((long *)param_1[9],&local_40);
                  if (uVar2 == 0) {
                    lVar7 = param_1[0x18];
                    uVar2 = 0;
                    if (lVar7 != 0) {
                      uVar2 = (uint)((long)(local_40 + lVar7 + -1) / lVar7);
                    }
                    goto LAB_01059770;
                  }
                  goto LAB_010595a8;
                }
LAB_01059784:
                if ((lVar9 == 0) && (uVar2 == 0)) {
                  if (sqlite3Hooks_0 != (code *)0x0) {
                    (*sqlite3Hooks_0)();
                  }
                  bVar6 = *(byte *)((long)param_1 + 0x16);
                  if ((bVar6 < 6) && ((1 << (ulong)(bVar6 & 0x1f) & 0x23U) != 0)) {
                    if (*(char *)((long)param_1 + 0x11) != '\0') {
                      if (bVar6 != 5) {
LAB_010597cc:
                        *(undefined1 *)((long)param_1 + 0x16) = 2;
                      }
                      goto LAB_010597d4;
                    }
                    iVar4 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],2);
                    if (iVar4 == 0) {
                      if (*(char *)((long)param_1 + 0x16) != '\x05') goto LAB_010597cc;
                      goto LAB_010597d4;
                    }
                  }
                  else {
LAB_010597d4:
                    if (*(code **)(lVar8 + 0x30) != (code *)0x0) {
                      (**(code **)(lVar8 + 0x30))(lVar8,param_1[0x1b],0);
                    }
                    if ((char)param_1[1] == '\0') {
                      pagerUnlockDb(param_1,1);
                    }
                  }
                  if (sqlite3Hooks_1 != (code *)0x0) {
                    (*sqlite3Hooks_1)();
                  }
                  goto LAB_01059a34;
                }
              }
              else {
LAB_01059770:
                if (uVar2 <= *(uint *)((long)param_1 + 0xbc)) goto LAB_01059784;
                *(uint *)((long)param_1 + 0xbc) = uVar2;
              }
              if (lVar9 == 0) {
                local_40 = CONCAT44(local_40._4_4_,0x801);
                uVar2 = (**(code **)(lVar8 + 0x28))(lVar8,param_1[0x1b],param_1[10],0x801,&local_40)
                ;
                if (uVar2 == 0xe) goto LAB_01059874;
                if (uVar2 != 0) goto LAB_01059718;
              }
              local_40 = local_40 & 0xffffffffffffff00;
              uVar3 = (**(code **)(*(long *)param_1[10] + 0x10))((long *)param_1[10],&local_40,1,0);
              uVar2 = 0;
              if (uVar3 != 0x20a) {
                uVar2 = uVar3;
              }
              if (lVar9 == 0) {
                plVar5 = (long *)param_1[10];
                if (*plVar5 != 0) {
                  (**(code **)(*plVar5 + 8))(plVar5);
                  *plVar5 = 0;
                }
              }
              bVar1 = (char)local_40 == '\0';
            }
            else {
LAB_01059718:
              bVar1 = true;
            }
            if (uVar2 != 0) goto LAB_010595a8;
            if (!bVar1) goto LAB_01059874;
          }
LAB_01059a34:
          if (((char)param_1[2] == '\0') && (*(char *)((long)param_1 + 0x1c) != '\0')) {
            uVar2 = (**(code **)(*(long *)param_1[9] + 0x10))
                              ((long *)param_1[9],&local_40,0x10,0x18);
            if (uVar2 != 0) {
              if (uVar2 != 0x20a) goto LAB_010595a4;
              local_40 = 0;
              lStack_38 = 0;
            }
            if ((param_1[0x11] != local_40 || param_1[0x12] != lStack_38) &&
               (pager_reset(param_1), *(char *)((long)param_1 + 0x1b) != '\0')) {
              (**(code **)(*(long *)param_1[9] + 0x90))((long *)param_1[9],0,0);
            }
          }
          uVar2 = pagerOpenWalIfPresent(param_1);
          lVar8 = param_1[0x24];
          if (lVar8 != 0) goto LAB_01059488;
          goto LAB_0105959c;
        }
        if (*(char *)((long)param_1 + 0x11) != '\0') {
LAB_01059604:
          if (bVar6 != 5) {
            *(undefined1 *)((long)param_1 + 0x16) = 1;
            goto LAB_010596b8;
          }
LAB_01059874:
          if (*(char *)((long)param_1 + 0x12) == '\0') {
            uVar2 = pagerLockDb(param_1,4);
            if (uVar2 == 0) {
              if (*(long *)param_1[10] == 0) {
                lVar8 = *param_1;
                uVar2 = (**(code **)(lVar8 + 0x38))(lVar8,param_1[0x1b],0,&local_40);
                plVar5 = (long *)param_1[10];
                if ((uVar2 == 0) && ((int)local_40 != 0)) {
                  local_14 = 0;
                  uVar2 = (**(code **)(lVar8 + 0x28))(lVar8,param_1[0x1b],plVar5,0x802,&local_14);
                  if (uVar2 == 0) {
                    if ((local_14 & 1) == 0) {
                      uVar2 = 0;
                    }
                    else {
                      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xe24a,
                                  &DAT_01004379);
                      plVar5 = (long *)param_1[10];
                      if (*plVar5 != 0) {
                        (**(code **)(*plVar5 + 8))(plVar5);
                        *plVar5 = 0;
                      }
                      uVar2 = 0xe;
                    }
                  }
                  plVar5 = (long *)param_1[10];
                }
                if (*plVar5 != 0) goto LAB_010599bc;
                if ((char)param_1[1] == '\0') {
                  pagerUnlockDb(param_1,1);
                }
LAB_01059a00:
                if (uVar2 == 0) goto LAB_01059a34;
              }
              else {
LAB_010599bc:
                uVar2 = pagerSyncHotJournal(param_1);
                if (uVar2 == 0) {
                  uVar2 = pager_playback(param_1,(char)param_1[2] == '\0');
                  *(undefined1 *)((long)param_1 + 0x15) = 0;
                  goto LAB_01059a00;
                }
              }
              if (((uVar2 & 0xff) == 0xd) || ((uVar2 & 0xff) == 10)) {
                *(uint *)(param_1 + 6) = uVar2;
                *(undefined1 *)((long)param_1 + 0x15) = 6;
                param_1[0x21] = (long)getPageError;
              }
            }
          }
          else {
            uVar2 = 0x308;
          }
          goto LAB_010595a8;
        }
        uVar2 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],1);
        if (uVar2 != 5) {
          if (uVar2 == 0) {
            bVar6 = *(byte *)((long)param_1 + 0x16);
            goto LAB_01059604;
          }
          goto LAB_010595a4;
        }
        iVar4 = (*(code *)param_1[0x1c])(param_1[0x1d]);
      } while (iVar4 != 0);
      uVar2 = 5;
      goto LAB_010595a8;
    }
    uVar2 = 0;
  }
  else {
LAB_01059488:
    local_40 = local_40 & 0xffffffff00000000;
    if (*(char *)(lVar8 + 0x40) != '\0') {
      if (*(char *)(lVar8 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar8 + 8) + 0x70))(*(long **)(lVar8 + 8),0,1,9);
      }
      *(undefined1 *)(lVar8 + 0x40) = 0;
      *(undefined4 *)(lVar8 + 0x7c) = 0;
      *(undefined1 *)(lVar8 + 0x43) = 0;
    }
    if (-1 < (short)*(ushort *)(lVar8 + 0x3c)) {
      if (*(char *)(lVar8 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar8 + 8) + 0x70))
                  (*(long **)(lVar8 + 8),*(ushort *)(lVar8 + 0x3c) + 3,1,5);
      }
      *(undefined2 *)(lVar8 + 0x3c) = 0xffff;
    }
    lVar8 = param_1[0x24];
    iVar4 = 1;
    do {
      uVar2 = walTryBeginRead(lVar8,&local_40,0,iVar4);
      iVar4 = iVar4 + 1;
    } while (uVar2 == 0xffffffff);
    if (uVar2 != 0 || (int)local_40 != 0) {
      lVar8 = param_1[0xe];
      *(int *)((long)param_1 + 0x84) = *(int *)((long)param_1 + 0x84) + 1;
      for (; lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x40)) {
        *(undefined4 *)(lVar8 + 0x18) = 1;
      }
      sqlite3PcacheTruncate(param_1[0x23],0);
      if (*(char *)((long)param_1 + 0x1b) != '\0') {
        (**(code **)(*(long *)param_1[9] + 0x90))((long *)param_1[9],0,0);
      }
    }
  }
LAB_0105959c:
  if ((((char)param_1[2] != '\0') || (*(char *)((long)param_1 + 0x15) != '\0')) || (uVar2 != 0)) {
LAB_010595a4:
    if (uVar2 != 0) {
LAB_010595a8:
      pager_unlock(param_1);
      return uVar2;
    }
    goto LAB_01059684;
  }
  lVar8 = param_1[0x24];
  if (((lVar8 == 0) || (*(short *)(lVar8 + 0x3c) < 0)) ||
     (uVar2 = *(uint *)(lVar8 + 0x5c), uVar2 == 0)) {
    lVar8 = *(long *)param_1[9];
    uVar2 = 0;
    if (lVar8 != 0) {
      local_40 = 0;
      uVar2 = (**(code **)(lVar8 + 0x30))((long *)param_1[9],&local_40);
      if (uVar2 != 0) goto LAB_010595a8;
      lVar8 = param_1[0x18];
      uVar2 = 0;
      if (lVar8 != 0) {
        uVar2 = (uint)((long)(local_40 + lVar8 + -1) / lVar8);
      }
      goto LAB_01059670;
    }
  }
  else {
LAB_01059670:
    if (*(uint *)((long)param_1 + 0xbc) < uVar2) {
      *(uint *)((long)param_1 + 0xbc) = uVar2;
    }
  }
  *(uint *)(param_1 + 4) = uVar2;
LAB_01059684:
  *(undefined1 *)((long)param_1 + 0x15) = 1;
  *(undefined1 *)((long)param_1 + 0x1c) = 1;
  return 0;
}

