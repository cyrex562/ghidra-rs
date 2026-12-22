
void last_valueStepFunc(long param_1,undefined8 param_2,undefined8 *param_3)

{
  long lVar1;
  long *plVar2;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar2 = (long *)createAggContext(param_1,0x10);
  }
  else {
    plVar2 = *(long **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (plVar2 != (long *)0x0) {
    lVar1 = *plVar2;
    if (lVar1 != 0) {
      if (((*(byte *)(lVar1 + 9) & 0x24) != 0) || (*(int *)(lVar1 + 0x20) != 0)) {
        vdbeMemClear(lVar1);
      }
      sqlite3DbFreeNN(*(undefined8 *)(lVar1 + 0x28));
    }
    lVar1 = sqlite3_value_dup(*param_3);
    *plVar2 = lVar1;
    if (lVar1 == 0) {
      sqlite3_result_error_nomem(param_1);
      return;
    }
    *(int *)(plVar2 + 1) = (int)plVar2[1] + 1;
  }
  return;
}

