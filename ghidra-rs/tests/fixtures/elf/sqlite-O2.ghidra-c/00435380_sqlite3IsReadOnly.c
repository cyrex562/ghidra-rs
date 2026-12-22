
undefined8 sqlite3IsReadOnly(long *param_1,undefined8 *param_2,int param_3)

{
  long lVar1;
  long *plVar2;
  code *pcVar3;
  
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    plVar2 = (long *)param_2[10];
    while( true ) {
      if (plVar2 == (long *)0x0) {
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
      if (*param_1 == *plVar2) break;
      plVar2 = (long *)plVar2[5];
    }
    if (*(long *)(*(long *)plVar2[1] + 0x68) != 0) {
      return 0;
    }
    goto LAB_0043543a;
  }
  if ((*(uint *)(param_2 + 6) & 0x1001) != 0) {
    lVar1 = *param_1;
    if ((*(uint *)(param_2 + 6) & 1) == 0) {
      if ((((*(ulong *)(lVar1 + 0x30) & 0x10000000) != 0) &&
          ((*(long *)(lVar1 + 0x230) == 0 && (*(int *)(lVar1 + 0xdc) == 0)))) &&
         ((*(int *)(lVar1 + 0x214) < 1 || (*(long *)(lVar1 + 0x238) != 0)))) {
LAB_0043543a:
        sqlite3ErrorMsg(param_1,"table %s may not be modified",*param_2);
        return 1;
      }
    }
    else if ((((uint)*(ulong *)(lVar1 + 0x30) & 0x10000001) != 1) &&
            (*(char *)((long)param_1 + 0x1e) == '\0')) goto LAB_0043543a;
  }
  if ((*(char *)((long)param_2 + 0x3f) == '\x02') && (param_3 == 0)) {
    sqlite3ErrorMsg(param_1,"cannot modify %s because it is a view",*param_2);
    return 1;
  }
  return 0;
}

