
ulong sqlite3PagerCommitPhaseOne_part_0(long param_1,char *param_2,int param_3)

{
  char cVar1;
  long *plVar2;
  int iVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  undefined8 uVar7;
  uint uVar8;
  ulong uVar9;
  long in_FS_OFFSET;
  long local_50;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (2 < *(byte *)(param_1 + 0x15)) {
    lVar5 = param_1;
    iVar3 = pagerFlushOnCommit(param_1,1);
    if (iVar3 == 0) {
      for (lVar5 = *(long *)(lVar5 + 0x70); lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x40)) {
        *(undefined4 *)(lVar5 + 0x18) = 1;
      }
LAB_0045f2e0:
      lVar5 = *(long *)(param_1 + 0x120);
    }
    else {
      if (*(long *)(lVar5 + 0x120) == 0) {
        if ((*(char *)(lVar5 + 0x17) == '\0') && (*(int *)(lVar5 + 0x20) != 0)) {
          uVar6 = (**(code **)(lVar5 + 0x108))();
          if (((int)uVar6 != 0) || (uVar6 = sqlite3PagerWrite(), (int)uVar6 != 0)) {
            if (local_50 != 0) {
              sqlite3PagerUnrefNotNull();
              uVar6 = uVar6 & 0xffffffff;
            }
            goto LAB_0045f2f0;
          }
          if (local_50 == 0) {
            *(undefined1 *)(param_1 + 0x17) = 1;
          }
          else {
            pager_write_changecounter_part_0();
            *(undefined1 *)(param_1 + 0x17) = 1;
            if (local_50 != 0) {
              sqlite3PagerUnrefNotNull();
            }
          }
        }
        if (((param_2 != (char *)0x0) && (*(char *)(param_1 + 9) != '\x04')) &&
           (plVar2 = *(long **)(param_1 + 0x50), *plVar2 != 0)) {
          *(undefined1 *)(param_1 + 0x18) = 1;
          cVar1 = *param_2;
          if (cVar1 == '\0') {
            uVar9 = 0;
            uVar8 = 0;
          }
          else {
            uVar8 = 0;
            uVar6 = 1;
            do {
              uVar9 = uVar6;
              uVar8 = uVar8 + (int)cVar1;
              cVar1 = param_2[uVar9];
              uVar6 = uVar9 + 1;
            } while (cVar1 != '\0');
            uVar9 = uVar9 & 0xffffffff;
          }
          lVar5 = *(long *)(param_1 + 0x60);
          if (*(char *)(param_1 + 0xc) != '\0') {
            if (lVar5 != 0) {
              lVar5 = ((lVar5 + -1) / (long)(ulong)*(uint *)(param_1 + 0xb8) + 1) *
                      (ulong)*(uint *)(param_1 + 0xb8);
            }
            *(long *)(param_1 + 0x60) = lVar5;
          }
          uVar4 = (int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0)) + 1;
          local_44 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 |
                     uVar4 * 0x1000000;
          uVar6 = (**(code **)(*plVar2 + 0x18))(plVar2,&local_44,4);
          if ((int)uVar6 != 0) goto LAB_0045f2f0;
          uVar4 = (uint)uVar9;
          uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                            (*(long **)(param_1 + 0x50),param_2,uVar9,lVar5 + 4);
          if ((int)uVar6 != 0) goto LAB_0045f2f0;
          lVar5 = lVar5 + 4 + (long)(int)uVar4;
          local_44 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18
          ;
          uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                            (*(long **)(param_1 + 0x50),&local_44,4,lVar5);
          if ((int)uVar6 != 0) goto LAB_0045f2f0;
          local_44 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18
          ;
          uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                            (*(long **)(param_1 + 0x50),&local_44,4,lVar5 + 4);
          if (((int)uVar6 != 0) ||
             (uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                                (*(long **)(param_1 + 0x50),&aJournalMagic,8,lVar5 + 8),
             (int)uVar6 != 0)) goto LAB_0045f2f0;
          *(long *)(param_1 + 0x60) = *(long *)(param_1 + 0x60) + (long)(int)(uVar4 + 0x14);
          uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x30))
                            (*(long **)(param_1 + 0x50),&local_50);
          if (((int)uVar6 != 0) ||
             ((*(long *)(param_1 + 0x60) < local_50 &&
              (uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x20))(), (int)uVar6 != 0))))
          goto LAB_0045f2f0;
        }
        uVar6 = (ulong)*(uint *)(param_1 + 0x30);
        if ((*(uint *)(param_1 + 0x30) != 0) ||
           (((*(long *)(param_1 + 0x120) == 0 &&
             (uVar6 = pager_wait_on_lock(param_1,4), (int)uVar6 != 0)) ||
            (uVar6 = syncJournal_part_0(param_1,0), (int)uVar6 != 0)))) goto LAB_0045f2f0;
        uVar7 = sqlite3PcacheDirtyList_isra_0(**(undefined8 **)(param_1 + 0x118));
        uVar6 = pager_write_pagelist(param_1,uVar7);
        if ((int)uVar6 != 0) goto LAB_0045f2f0;
        plVar2 = *(long **)(param_1 + 0x118);
        lVar5 = *plVar2;
        while (lVar5 != 0) {
          sqlite3PcacheMakeClean();
          lVar5 = *plVar2;
        }
        uVar8 = *(uint *)(param_1 + 0x20);
        if (((*(uint *)(param_1 + 0x28) < uVar8) &&
            (uVar6 = pager_truncate(param_1,uVar8 - ((int)((long)sqlite3PendingByte /
                                                          *(long *)(param_1 + 0xc0)) + 1U == uVar8),
                                    (long)sqlite3PendingByte % *(long *)(param_1 + 0xc0)),
            (int)uVar6 != 0)) ||
           ((param_3 == 0 && (uVar6 = sqlite3PagerSync(param_1,param_2), (int)uVar6 != 0))))
        goto LAB_0045f2f0;
        goto LAB_0045f2e0;
      }
      local_50 = 0;
      lVar5 = sqlite3PcacheDirtyList_isra_0(**(undefined8 **)(lVar5 + 0x118));
      if (lVar5 == 0) {
        (**(code **)(param_1 + 0x108))(param_1,1,&local_50,0);
        *(undefined8 *)(local_50 + 0x20) = 0;
        lVar5 = local_50;
      }
      uVar6 = pagerWalFrames(param_1,lVar5,*(undefined4 *)(param_1 + 0x20),1);
      if (local_50 != 0) {
        sqlite3PagerUnrefNotNull();
        uVar6 = uVar6 & 0xffffffff;
      }
      if ((int)uVar6 != 0) goto LAB_0045f2f0;
      plVar2 = *(long **)(param_1 + 0x118);
      if (*plVar2 == 0) goto LAB_0045f2e0;
      do {
        sqlite3PcacheMakeClean();
      } while (*plVar2 != 0);
      lVar5 = *(long *)(param_1 + 0x120);
    }
    if (lVar5 == 0) {
      *(undefined1 *)(param_1 + 0x15) = 5;
      uVar6 = 0;
      goto LAB_0045f2f0;
    }
  }
  uVar6 = 0;
LAB_0045f2f0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

