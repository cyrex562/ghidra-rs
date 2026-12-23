
undefined1 sqlite3PagerSetJournalMode(long *param_1,uint param_2)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  code *pcVar4;
  long lVar5;
  long *plVar6;
  
  bVar1 = *(byte *)((long)param_1 + 9);
  if ((((*(char *)((long)param_1 + 0x13) != '\0') && (param_2 != 4)) && (param_2 != 2)) ||
     (param_2 == bVar1)) goto LAB_010727e0;
  *(char *)((long)param_1 + 9) = (char)param_2;
  if ((((param_2 & 1) != 0) || ((bVar1 & 5) != 1)) || ((char)param_1[1] != '\0')) {
    if (param_2 == 2) {
      plVar6 = (long *)param_1[10];
      if (*plVar6 != 0) {
        (**(code **)(*plVar6 + 8))(plVar6);
        *plVar6 = 0;
      }
    }
    goto LAB_010727e0;
  }
  plVar6 = (long *)param_1[10];
  if (*plVar6 != 0) {
    (**(code **)(*plVar6 + 8))(plVar6);
    *plVar6 = 0;
  }
  if (1 < *(byte *)((long)param_1 + 0x16)) {
    pcVar4 = *(code **)(*param_1 + 0x30);
    if (pcVar4 != (code *)0x0) {
      (*pcVar4)(*param_1,param_1[0x1b],0);
    }
    goto LAB_010727e0;
  }
  cVar2 = *(char *)((long)param_1 + 0x15);
  if (cVar2 == '\0') {
    iVar3 = sqlite3PagerSharedLock(param_1);
    if (*(char *)((long)param_1 + 0x15) == '\x01') goto LAB_010728a4;
    if (iVar3 == 0) goto LAB_0107290c;
  }
  else {
    if (cVar2 == '\x01') {
LAB_010728a4:
      bVar1 = *(byte *)((long)param_1 + 0x16);
      if ((5 < bVar1) || ((1 << (ulong)(bVar1 & 0x1f) & 0x23U) == 0)) goto LAB_0107290c;
      if (*(char *)((long)param_1 + 0x11) != '\0') {
        if (bVar1 != 5) {
LAB_010728d4:
          *(undefined1 *)((long)param_1 + 0x16) = 2;
        }
        goto LAB_0107290c;
      }
      iVar3 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],2);
      if (iVar3 == 0) {
        if (*(char *)((long)param_1 + 0x16) != '\x05') goto LAB_010728d4;
        goto LAB_0107290c;
      }
    }
    else {
LAB_0107290c:
      pcVar4 = *(code **)(*param_1 + 0x30);
      if (pcVar4 != (code *)0x0) {
        (*pcVar4)(*param_1,param_1[0x1b],0);
      }
      if (cVar2 == '\x01') {
        lVar5 = *(long *)param_1[9];
        if (lVar5 != 0) {
          if (*(char *)((long)param_1 + 0x11) == '\0') {
            (**(code **)(lVar5 + 0x40))((long *)param_1[9],1);
          }
          if (*(char *)((long)param_1 + 0x16) != '\x05') {
            *(undefined1 *)((long)param_1 + 0x16) = 1;
          }
        }
        *(char *)((long)param_1 + 0x17) = (char)param_1[2];
        goto LAB_010727e0;
      }
    }
    if (cVar2 != '\0') goto LAB_010727e0;
  }
  pager_unlock(param_1);
LAB_010727e0:
  return *(undefined1 *)((long)param_1 + 9);
}

