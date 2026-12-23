
uint sqlite3BtreeCommitPhaseTwo(long *param_1,int param_2)

{
  long *plVar1;
  int iVar2;
  uint uVar3;
  code *pcVar4;
  long lVar5;
  
  lVar5 = param_1[2];
  if ((char)lVar5 == '\0') {
    return 0;
  }
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  if ((char)lVar5 != '\x02') goto LAB_0103a6bc;
  lVar5 = *plVar1;
  uVar3 = *(uint *)(lVar5 + 0x30);
  if (uVar3 == 0) {
    *(int *)(lVar5 + 0x84) = *(int *)(lVar5 + 0x84) + 1;
    if (((*(char *)(lVar5 + 0x15) != '\x02') || (*(char *)(lVar5 + 8) == '\0')) ||
       (*(char *)(lVar5 + 9) != '\x01')) {
      uVar3 = pager_end_transaction(lVar5,*(undefined1 *)(lVar5 + 0x18),1);
      if (((uVar3 & 0xff) == 0xd) || ((uVar3 & 0xff) == 10)) {
        *(uint *)(lVar5 + 0x30) = uVar3;
        *(undefined1 *)(lVar5 + 0x15) = 6;
        if (uVar3 == 0) {
          if (*(char *)(lVar5 + 0x1b) == '\0') {
            pcVar4 = getPageNormal;
          }
          else {
            pcVar4 = getPageMMap;
          }
          *(code **)(lVar5 + 0x108) = pcVar4;
          goto LAB_0103a690;
        }
        *(code **)(lVar5 + 0x108) = getPageError;
      }
      goto LAB_0103a5c8;
    }
    *(undefined1 *)(lVar5 + 0x15) = 1;
  }
  else {
LAB_0103a5c8:
    if ((param_2 == 0) && (uVar3 != 0)) {
      return uVar3;
    }
  }
LAB_0103a690:
  iVar2 = *(int *)((long)param_1 + 0x1c);
  *(undefined1 *)((long)plVar1 + 0x24) = 1;
  lVar5 = plVar1[0xc];
  *(int *)((long)param_1 + 0x1c) = iVar2 + -1;
  sqlite3BitvecDestroy(lVar5);
  plVar1[0xc] = 0;
LAB_0103a6bc:
  btreeEndTransaction(param_1);
  return 0;
}

