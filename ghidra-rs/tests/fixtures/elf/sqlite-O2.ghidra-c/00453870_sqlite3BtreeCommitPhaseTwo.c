
ulong sqlite3BtreeCommitPhaseTwo(long *param_1,uint param_2)

{
  long *plVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  
  lVar3 = param_1[2];
  if ((char)lVar3 == '\0') {
    return 0;
  }
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  if ((char)lVar3 != '\x02') goto LAB_00453895;
  lVar3 = *plVar1;
  uVar4 = (ulong)*(uint *)(lVar3 + 0x30);
  if (*(uint *)(lVar3 + 0x30) == 0) {
    *(int *)(lVar3 + 0x84) = *(int *)(lVar3 + 0x84) + 1;
    if (((*(char *)(lVar3 + 0x15) == '\x02') && (*(char *)(lVar3 + 8) != '\0')) &&
       (*(char *)(lVar3 + 9) == '\x01')) {
      *(undefined1 *)(lVar3 + 0x15) = 1;
    }
    else {
      uVar4 = pager_end_transaction(lVar3,*(undefined1 *)(lVar3 + 0x18),1);
      uVar2 = (uint)uVar4;
      if (((char)uVar4 == '\r') || ((uVar2 & 0xff) == 10)) {
        *(uint *)(lVar3 + 0x30) = uVar2;
        *(undefined1 *)(lVar3 + 0x15) = 6;
        *(code **)(lVar3 + 0x108) = getPageError;
      }
      if (uVar2 != 0) goto LAB_0045390d;
    }
  }
  else {
LAB_0045390d:
    if ((param_2 & 1) == 0) {
      return uVar4;
    }
  }
  *(int *)((long)param_1 + 0x1c) = *(int *)((long)param_1 + 0x1c) + -1;
  *(undefined1 *)((long)plVar1 + 0x24) = 1;
  sqlite3BitvecDestroy(plVar1[0xc]);
  plVar1[0xc] = 0;
LAB_00453895:
  btreeEndTransaction(param_1);
  return 0;
}

