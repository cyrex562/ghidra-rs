
undefined8 sqlite3Close(long param_1,int param_2)

{
  char cVar1;
  int iVar2;
  undefined8 *puVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  long *plVar7;
  
  if (param_1 == 0) {
    return 0;
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if ((cVar1 != -0x46 && cVar1 != 'v') && (cVar1 != 'm')) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x28f53,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  if ((*(byte *)(param_1 + 0x6a) & 8) != 0) {
    (**(code **)(param_1 + 0xf0))(8,*(undefined8 *)(param_1 + 0xf8),param_1,0);
  }
  iVar2 = *(int *)(param_1 + 0x28);
  if (0 < iVar2) {
    lVar6 = *(long *)(param_1 + 0x20);
    lVar4 = lVar6;
    do {
      puVar3 = *(undefined8 **)(lVar4 + 8);
      if (puVar3 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar3[1] + 8) = *puVar3;
      }
      lVar4 = lVar4 + 0x20;
    } while ((long)iVar2 * 0x20 + lVar6 != lVar4);
    lVar4 = 0;
    do {
      lVar6 = *(long *)(lVar6 + 0x18 + lVar4 * 0x20);
      if (lVar6 != 0) {
        for (puVar3 = *(undefined8 **)(lVar6 + 0x10); puVar3 != (undefined8 *)0x0;
            puVar3 = (undefined8 *)*puVar3) {
          lVar6 = puVar3[2];
          if ((*(char *)(lVar6 + 0x3f) == '\x01') &&
             (plVar7 = *(long **)(lVar6 + 0x50), plVar7 != (long *)0x0)) {
            plVar5 = (long *)(lVar6 + 0x50);
            do {
              if (param_1 == *plVar7) {
                *plVar5 = plVar7[5];
                sqlite3VtabUnlock();
                break;
              }
              plVar5 = plVar7 + 5;
              plVar7 = (long *)plVar7[5];
            } while (plVar7 != (long *)0x0);
          }
        }
      }
      lVar4 = lVar4 + 1;
      if (*(int *)(param_1 + 0x28) <= (int)lVar4) break;
      lVar6 = *(long *)(param_1 + 0x20);
    } while( true );
  }
  for (puVar3 = *(undefined8 **)(param_1 + 0x220); puVar3 != (undefined8 *)0x0;
      puVar3 = (undefined8 *)*puVar3) {
    lVar6 = *(long *)(puVar3[2] + 0x28);
    if ((lVar6 != 0) && (plVar7 = *(long **)(lVar6 + 0x50), plVar7 != (long *)0x0)) {
      plVar5 = (long *)(lVar6 + 0x50);
      do {
        if (param_1 == *plVar7) {
          *plVar5 = plVar7[5];
          sqlite3VtabUnlock();
          break;
        }
        plVar5 = plVar7 + 5;
        plVar7 = (long *)plVar7[5];
      } while (plVar7 != (long *)0x0);
    }
  }
  lVar6 = *(long *)(param_1 + 0x240);
  if (lVar6 != 0) {
    lVar4 = *(long *)(param_1 + 8);
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (; lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x10)) {
      *(byte *)(lVar4 + 0xce) = *(byte *)(lVar4 + 0xce) & 0xfc | 1;
    }
    do {
      lVar4 = *(long *)(lVar6 + 0x28);
      sqlite3VtabUnlock(lVar6);
      lVar6 = lVar4;
    } while (lVar4 != 0);
  }
  callFinaliser(param_1,0x88);
  if (param_2 == 0) {
    if (*(long *)(param_1 + 8) != 0) {
LAB_0046510a:
      sqlite3ErrorWithMsg(param_1,5,
                          "unable to close due to unfinalized statements or unfinished backups");
      return 5;
    }
    if (0 < *(int *)(param_1 + 0x28)) {
      lVar4 = *(long *)(param_1 + 0x20);
      lVar6 = (long)*(int *)(param_1 + 0x28) * 0x20 + lVar4;
      do {
        if ((*(long *)(lVar4 + 8) != 0) && (*(int *)(*(long *)(lVar4 + 8) + 0x18) != 0))
        goto LAB_0046510a;
        lVar4 = lVar4 + 0x20;
      } while (lVar6 != lVar4);
    }
  }
  *(undefined1 *)(param_1 + 0x6d) = 0xa7;
  sqlite3LeaveMutexAndCloseZombie(param_1);
  return 0;
}

