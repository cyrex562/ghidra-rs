
undefined8 sqlite3IsReadOnly(long *param_1,undefined8 *param_2,int param_3)

{
  long lVar1;
  char *pcVar2;
  long *plVar3;
  long *plVar4;
  
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    plVar3 = param_2 + 10;
    do {
      plVar4 = (long *)*plVar3;
      plVar3 = plVar4 + 5;
    } while (*plVar4 != *param_1);
    if (*(long *)(*(long *)plVar4[1] + 0x68) != 0) {
      return 0;
    }
    goto LAB_010d6b74;
  }
  if ((*(uint *)(param_2 + 6) & 0x1001) != 0) {
    lVar1 = *param_1;
    if ((*(uint *)(param_2 + 6) & 1) == 0) {
      if (((((uint)*(ulong *)(lVar1 + 0x30) >> 0x1c & 1) != 0) &&
          ((*(long *)(lVar1 + 0x230) == 0 && (*(int *)(lVar1 + 0xdc) == 0)))) &&
         ((*(int *)(lVar1 + 0x214) < 1 || (*(long *)(lVar1 + 0x238) != 0)))) {
LAB_010d6b74:
        pcVar2 = "table %s may not be modified";
        goto LAB_010d6b7c;
      }
    }
    else if (((*(ulong *)(lVar1 + 0x30) & 0x10000001) != 1) &&
            (*(char *)((long)param_1 + 0x1e) == '\0')) goto LAB_010d6b74;
  }
  if (param_3 != 0) {
    return 0;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\x02') {
    return 0;
  }
  pcVar2 = "cannot modify %s because it is a view";
LAB_010d6b7c:
  sqlite3ErrorMsg(param_1,pcVar2,*param_2);
  return 1;
}

