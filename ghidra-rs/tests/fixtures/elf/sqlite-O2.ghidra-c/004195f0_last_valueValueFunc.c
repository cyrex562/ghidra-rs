
void last_valueValueFunc(undefined8 *param_1)

{
  long *plVar1;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar1 = (long *)createAggContext(param_1,0);
    if ((plVar1 == (long *)0x0) || (*plVar1 == 0)) {
      return;
    }
    sqlite3VdbeMemCopy(*param_1);
    return;
  }
  plVar1 = *(long **)(param_1[2] + 0x10);
  if ((plVar1 == (long *)0x0) || (*plVar1 == 0)) {
    return;
  }
  sqlite3VdbeMemCopy(*param_1);
  return;
}

