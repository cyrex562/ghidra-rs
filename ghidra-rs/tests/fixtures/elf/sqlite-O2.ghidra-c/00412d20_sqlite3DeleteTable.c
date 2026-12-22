
void sqlite3DeleteTable(long param_1,long param_2)

{
  int *piVar1;
  
  if (param_2 == 0) {
    return;
  }
  if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
    piVar1 = (int *)(param_2 + 0x2c);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 != 0) {
      return;
    }
  }
  deleteTable();
  return;
}

