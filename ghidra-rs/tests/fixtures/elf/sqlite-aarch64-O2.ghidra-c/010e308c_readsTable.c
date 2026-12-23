
undefined8 readsTable(long *param_1,int param_2,long param_3)

{
  long *plVar1;
  long *plVar2;
  ulong uVar3;
  char *pcVar4;
  long lVar5;
  
  plVar1 = (long *)param_1[2];
  if (plVar1 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar1 = (long *)sqlite3VdbeCreate(param_1);
  }
  if (*(char *)(param_3 + 0x3f) == '\x01') {
    plVar2 = *(long **)(param_3 + 0x50);
    if (plVar2 != (long *)0x0) {
      do {
        if (*plVar2 == *param_1) break;
        plVar2 = (long *)plVar2[5];
      } while (plVar2 != (long *)0x0);
    }
  }
  else {
    plVar2 = (long *)0x0;
  }
  if (1 < (int)*(uint *)(plVar1 + 0x13)) {
    uVar3 = 1;
    do {
      pcVar4 = &sqlite3VdbeGetOp_dummy;
      if (*(char *)(*plVar1 + 99) == '\0') {
        pcVar4 = (char *)(plVar1[0x12] + uVar3 * 0x18);
      }
      if (*pcVar4 == -0x55) {
        if (*(long **)(pcVar4 + 0x10) == plVar2) {
          return 1;
        }
      }
      else if ((*pcVar4 == 'd') && (*(int *)(pcVar4 + 0xc) == param_2)) {
        if (*(int *)(pcVar4 + 8) == *(int *)(param_3 + 0x28)) {
          return 1;
        }
        for (lVar5 = *(long *)(param_3 + 0x10); lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x28)) {
          if (*(int *)(pcVar4 + 8) == *(int *)(lVar5 + 0x58)) {
            return 1;
          }
        }
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 != *(uint *)(plVar1 + 0x13));
  }
  return 0;
}

