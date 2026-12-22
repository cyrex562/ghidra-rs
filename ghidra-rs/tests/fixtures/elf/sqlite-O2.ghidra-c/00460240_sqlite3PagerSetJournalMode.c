
uint sqlite3PagerSetJournalMode(long *param_1,uint param_2)

{
  byte bVar1;
  char cVar2;
  long *plVar3;
  int iVar4;
  code *pcVar5;
  long lVar6;
  
  bVar1 = *(byte *)((long)param_1 + 9);
  if (((*(char *)((long)param_1 + 0x13) != '\0') && ((param_2 - 2 & 0xfffffffd) != 0)) ||
     (param_2 == bVar1)) {
    return (uint)bVar1;
  }
  *(char *)((long)param_1 + 9) = (char)param_2;
  if (((char)param_1[1] != '\0') || ((bVar1 & 5) != 1)) {
    if (param_2 == 2) {
      plVar3 = (long *)param_1[10];
      if (*plVar3 == 0) {
        return 2;
      }
      (**(code **)(*plVar3 + 8))(plVar3);
      *plVar3 = 0;
      goto LAB_004602b8;
    }
LAB_00460276:
    return param_2 & 0xff;
  }
  if ((param_2 & 1) != 0) goto LAB_00460276;
  plVar3 = (long *)param_1[10];
  if (*plVar3 != 0) {
    (**(code **)(*plVar3 + 8))(plVar3);
    *plVar3 = 0;
  }
  if (1 < *(byte *)((long)param_1 + 0x16)) {
    pcVar5 = *(code **)(*param_1 + 0x30);
    if (pcVar5 != (code *)0x0) {
      (*pcVar5)(*param_1,param_1[0x1b],0);
      return (uint)*(byte *)((long)param_1 + 9);
    }
    goto LAB_004602b8;
  }
  cVar2 = *(char *)((long)param_1 + 0x15);
  if (cVar2 == '\0') {
    iVar4 = sqlite3PagerSharedLock(param_1);
    if (*(char *)((long)param_1 + 0x15) != '\x01') {
      if (iVar4 == 0) {
        pcVar5 = *(code **)(*param_1 + 0x30);
        if (pcVar5 != (code *)0x0) {
          (*pcVar5)(*param_1,param_1[0x1b],0);
        }
      }
      goto LAB_004603db;
    }
    iVar4 = pagerLockDb(param_1,2);
    if (iVar4 != 0) goto LAB_004603db;
    lVar6 = *param_1;
    pcVar5 = *(code **)(lVar6 + 0x30);
    if (pcVar5 == (code *)0x0) goto LAB_004603db;
  }
  else if (cVar2 == '\x01') {
    iVar4 = pagerLockDb(param_1,2);
    if (iVar4 != 0) goto LAB_004602b8;
    lVar6 = *param_1;
    pcVar5 = *(code **)(lVar6 + 0x30);
    if (pcVar5 == (code *)0x0) goto LAB_00460377;
  }
  else {
    lVar6 = *param_1;
    pcVar5 = *(code **)(lVar6 + 0x30);
    if (pcVar5 == (code *)0x0) goto LAB_004602b8;
  }
  (*pcVar5)(lVar6,param_1[0x1b],0);
  if (cVar2 == '\x01') {
LAB_00460377:
    lVar6 = *(long *)param_1[9];
    if (lVar6 != 0) {
      if (*(char *)((long)param_1 + 0x11) == '\0') {
        (**(code **)(lVar6 + 0x40))((long *)param_1[9],1);
      }
      if (*(char *)((long)param_1 + 0x16) != '\x05') {
        *(undefined1 *)((long)param_1 + 0x16) = 1;
      }
    }
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    return (uint)*(byte *)((long)param_1 + 9);
  }
  if (cVar2 != '\0') {
LAB_004602b8:
    return (uint)*(byte *)((long)param_1 + 9);
  }
LAB_004603db:
  pager_unlock(param_1);
  return (uint)*(byte *)((long)param_1 + 9);
}

