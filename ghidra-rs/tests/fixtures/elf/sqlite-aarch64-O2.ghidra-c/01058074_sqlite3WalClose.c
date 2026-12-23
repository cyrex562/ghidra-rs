
int sqlite3WalClose(long *param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
                   long param_5)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  code *pcVar5;
  long lVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  int local_44;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  if (param_5 == 0) {
    iVar2 = 0;
LAB_01058118:
    iVar4 = 0;
  }
  else {
    iVar2 = (**(code **)(*(long *)param_1[1] + 0x38))((long *)param_1[1],4);
    if (iVar2 != 0) goto LAB_01058118;
    if (*(char *)((long)param_1 + 0x3f) == '\0') {
      *(undefined1 *)((long)param_1 + 0x3f) = 1;
    }
    iVar2 = sqlite3WalCheckpoint(param_1,param_2,0,0,0,param_3,param_4,param_5,0,0);
    if (iVar2 != 0) goto LAB_01058118;
    local_44 = -1;
    lVar9 = *(long *)param_1[1];
    if ((lVar9 == 0) ||
       ((**(code **)(lVar9 + 0x50))((long *)param_1[1],10,&local_44), local_44 != 1)) {
      iVar4 = 1;
    }
    else {
      if (-1 < param_1[4]) {
        walLimitSize(param_1,0);
      }
      iVar4 = 0;
    }
    iVar2 = 0;
  }
  cVar1 = *(char *)((long)param_1 + 0x3f);
  if ((cVar1 == '\x02') || (*(char *)((long)param_1 + 0x46) != '\0')) {
    iVar3 = (int)param_1[5];
    if (0 < iVar3) {
      lVar6 = param_1[6];
      lVar9 = 0;
      do {
        lVar7 = *(long *)(lVar6 + lVar9 * 8);
        if (lVar7 != 0) {
          if (sqlite3Config != 0) {
            iVar3 = (*DAT_01118580)(lVar7);
            sqlite3Stat = sqlite3Stat - iVar3;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar7);
          lVar6 = param_1[6];
          iVar3 = (int)param_1[5];
        }
        *(undefined8 *)(lVar6 + lVar9 * 8) = 0;
        lVar9 = lVar9 + 1;
      } while (lVar9 < iVar3);
      cVar1 = *(char *)((long)param_1 + 0x3f);
    }
    if (cVar1 == '\x02') goto LAB_010581d8;
  }
  (**(code **)(*(long *)param_1[1] + 0x80))((long *)param_1[1],iVar4);
LAB_010581d8:
  plVar8 = (long *)param_1[2];
  if (*plVar8 != 0) {
    (**(code **)(*plVar8 + 8))(plVar8);
    *plVar8 = 0;
  }
  if (iVar4 != 0) {
    if (sqlite3Hooks_0 != (code *)0x0) {
      (*sqlite3Hooks_0)();
    }
    pcVar5 = *(code **)(*param_1 + 0x30);
    if (pcVar5 != (code *)0x0) {
      (*pcVar5)(*param_1,param_1[0x10],0);
    }
    if (sqlite3Hooks_1 != (code *)0x0) {
      (*sqlite3Hooks_1)();
    }
  }
  lVar9 = param_1[6];
  if (lVar9 != 0) {
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(lVar9);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar9);
  }
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(param_1);
  return iVar2;
}

