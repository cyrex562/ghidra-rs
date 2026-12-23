
int sqlite3PagerCommitPhaseOne(long param_1,undefined8 param_2,int param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  long *plVar5;
  long lVar6;
  long lVar7;
  code *pcVar8;
  undefined8 uVar9;
  long lVar10;
  long local_38;
  
  if (*(int *)(param_1 + 0x30) != 0) {
    return *(int *)(param_1 + 0x30);
  }
  if ((DAT_011186d8 != (code *)0x0) && (iVar3 = (*DAT_011186d8)(400), iVar3 != 0)) {
    return 10;
  }
  if (*(byte *)(param_1 + 0x15) < 3) {
    return 0;
  }
  if (*(char *)(param_1 + 0x10) == '\0') {
LAB_0103a368:
    if (*(long *)(param_1 + 0x120) == 0) {
      iVar3 = pager_incr_changecounter();
      if (((iVar3 != 0) || (iVar3 = writeSuperJournal(param_1,param_2), iVar3 != 0)) ||
         (iVar3 = syncJournal(param_1,0), iVar3 != 0)) {
        return iVar3;
      }
      uVar4 = sqlite3PcacheDirtyList(*(undefined8 *)(param_1 + 0x118));
      iVar3 = pager_write_pagelist(param_1,uVar4);
      if (iVar3 != 0) {
        return iVar3;
      }
      sqlite3PcacheCleanAll(*(undefined8 *)(param_1 + 0x118));
      uVar2 = *(uint *)(param_1 + 0x20);
      if (*(uint *)(param_1 + 0x28) < uVar2) {
        iVar3 = 0;
        if (*(long *)(param_1 + 0xc0) != 0) {
          iVar3 = (int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0));
        }
        iVar3 = pager_truncate(param_1,uVar2 - (uVar2 == iVar3 + 1U));
        if (iVar3 != 0) {
          return iVar3;
        }
      }
      if ((param_3 == 0) && (iVar3 = sqlite3PagerSync(param_1,param_2), iVar3 != 0)) {
        return iVar3;
      }
    }
    else {
      local_38 = 0;
      lVar7 = sqlite3PcacheDirtyList(*(undefined8 *)(param_1 + 0x118));
      if (lVar7 == 0) {
        (**(code **)(param_1 + 0x108))(param_1,1,&local_38,0);
        *(undefined8 *)(local_38 + 0x20) = 0;
        lVar7 = local_38;
      }
      iVar3 = pagerWalFrames(param_1,lVar7,*(undefined4 *)(param_1 + 0x20),1);
      if (local_38 != 0) {
        if ((*(ushort *)(local_38 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease(local_38);
        }
        else {
          lVar7 = *(long *)(local_38 + 0x28);
          iVar1 = *(int *)(local_38 + 0x30);
          uVar4 = *(undefined8 *)(local_38 + 8);
          lVar6 = *(long *)(lVar7 + 0xc0);
          plVar5 = *(long **)(lVar7 + 0x48);
          lVar10 = *plVar5;
          uVar9 = *(undefined8 *)(lVar7 + 0xa8);
          *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
          pcVar8 = *(code **)(lVar10 + 0x90);
          *(long *)(lVar7 + 0xa8) = local_38;
          *(undefined8 *)(local_38 + 0x20) = uVar9;
          (*pcVar8)(plVar5,lVar6 * (ulong)(iVar1 - 1),uVar4);
        }
      }
      if (iVar3 != 0) {
        return iVar3;
      }
      sqlite3PcacheCleanAll(*(undefined8 *)(param_1 + 0x118));
    }
  }
  else {
    if (**(long **)(param_1 + 0x48) != 0) {
      plVar5 = *(long **)(param_1 + 0x118);
      iVar3 = *(int *)((long)plVar5 + 0x1c);
      if (iVar3 < 0) {
        lVar7 = (long)(int)plVar5[5] + (long)*(int *)((long)plVar5 + 0x24);
        lVar6 = 0;
        if (lVar7 != 0) {
          lVar6 = ((long)iVar3 * -0x400) / lVar7;
        }
        if (999999999 < lVar6) {
          lVar6 = 1000000000;
        }
        iVar3 = (int)lVar6;
      }
      lVar7 = *plVar5;
      if (lVar7 == 0) {
        lVar6 = 0;
      }
      else {
        lVar6 = 0;
        do {
          lVar7 = *(long *)(lVar7 + 0x38);
          lVar6 = lVar6 + 100;
        } while (lVar7 != 0);
      }
      if (iVar3 != 0) {
        iVar1 = 0;
        if ((long)iVar3 != 0) {
          iVar1 = (int)(lVar6 / (long)iVar3);
        }
        if (0x18 < iVar1) goto LAB_0103a368;
      }
    }
    for (lVar7 = *(long *)(param_1 + 0x70); lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x40)) {
      *(undefined4 *)(lVar7 + 0x18) = 1;
    }
  }
  if (*(long *)(param_1 + 0x120) == 0) {
    *(undefined1 *)(param_1 + 0x15) = 5;
    return 0;
  }
  return 0;
}

