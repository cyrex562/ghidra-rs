
ulong sqlite3PagerCloseWal(long *param_1,undefined8 param_2)

{
  code *pcVar1;
  char cVar2;
  long lVar3;
  ulong uVar4;
  int *piVar5;
  code *pcVar6;
  int local_2c;
  long local_28;
  
  lVar3 = param_1[0x24];
  if (lVar3 == 0) {
    cVar2 = *(char *)((long)param_1 + 0x16);
    local_2c = 0;
    if ((cVar2 == '\x05') || (cVar2 == '\0')) {
      if (*(char *)((long)param_1 + 0x11) == '\0') {
        uVar4 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],1);
        if ((int)uVar4 != 0) {
          return uVar4;
        }
        cVar2 = *(char *)((long)param_1 + 0x16);
      }
      if (cVar2 != '\x05') {
        *(undefined1 *)((long)param_1 + 0x16) = 1;
      }
    }
    uVar4 = (**(code **)(*param_1 + 0x38))(*param_1,param_1[0x25],0,&local_2c);
    if (((int)uVar4 == 0) && (local_2c != 0)) {
      uVar4 = pagerOpenWal(param_1);
    }
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    lVar3 = param_1[0x24];
    if (lVar3 == 0) {
      return 0;
    }
  }
  if ((*(byte *)((long)param_1 + 0x16) < 4) || (*(byte *)((long)param_1 + 0x16) == 5)) {
    if (*(char *)((long)param_1 + 0x11) == '\0') {
      uVar4 = (**(code **)(*(long *)param_1[9] + 0x38))((long *)param_1[9],4);
      if ((int)uVar4 != 0) goto LAB_01072718;
      lVar3 = param_1[0x24];
    }
    *(undefined1 *)((long)param_1 + 0x16) = 4;
  }
  uVar4 = sqlite3WalClose(lVar3,param_2,*(undefined1 *)((long)param_1 + 0xf),(int)param_1[0x18],
                          param_1[0x22]);
  param_1[0x24] = 0;
  piVar5 = *(int **)param_1[9];
  if ((piVar5 != (int *)0x0) && (2 < *piVar5)) {
    local_28 = param_1[0x14];
    pcVar6 = *(code **)(piVar5 + 0x14);
    pcVar1 = getPageMMap;
    if (local_28 < 1) {
      pcVar1 = getPageNormal;
    }
    *(bool *)((long)param_1 + 0x1b) = 0 < local_28;
    if ((int)param_1[6] != 0) {
      pcVar1 = getPageError;
    }
    uVar4 = uVar4 & 0xffffffff;
    param_1[0x21] = (long)pcVar1;
    (*pcVar6)((undefined8 *)param_1[9],0x12,&local_28);
  }
  if ((int)uVar4 == 0) {
    return uVar4;
  }
  if ((char)param_1[1] != '\0') {
    return uVar4;
  }
LAB_01072718:
  lVar3 = *(long *)param_1[9];
  if (lVar3 != 0) {
    if (*(char *)((long)param_1 + 0x11) == '\0') {
      uVar4 = uVar4 & 0xffffffff;
      (**(code **)(lVar3 + 0x40))((long *)param_1[9],1);
    }
    if (*(char *)((long)param_1 + 0x16) != '\x05') {
      *(undefined1 *)((long)param_1 + 0x16) = 1;
    }
  }
  *(char *)((long)param_1 + 0x17) = (char)param_1[2];
  return uVar4;
}

