
void first_valueStepFunc(long param_1,undefined8 param_2,undefined8 *param_3)

{
  long lVar1;
  long lVar2;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0x10);
  }
  else {
    lVar1 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if ((lVar1 != 0) && (*(long *)(lVar1 + 8) == 0)) {
    lVar2 = sqlite3_value_dup(*param_3);
    *(long *)(lVar1 + 8) = lVar2;
    if (lVar2 == 0) {
      sqlite3_result_error_nomem(param_1);
      return;
    }
  }
  return;
}

