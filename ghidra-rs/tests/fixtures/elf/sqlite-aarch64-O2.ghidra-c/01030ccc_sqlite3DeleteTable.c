
void sqlite3DeleteTable(long param_1,long param_2)

{
  int iVar1;
  
  if (param_2 == 0) {
    return;
  }
  if (((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) &&
     (iVar1 = *(int *)(param_2 + 0x2c) + -1, *(int *)(param_2 + 0x2c) = iVar1, iVar1 != 0)) {
    return;
  }
  deleteTable();
  return;
}

