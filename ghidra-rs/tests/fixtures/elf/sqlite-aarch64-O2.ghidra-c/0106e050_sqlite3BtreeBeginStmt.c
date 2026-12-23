
undefined8 sqlite3BtreeBeginStmt(long *param_1,int param_2)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = *(long *)param_1[1];
  ((long *)param_1[1])[1] = *param_1;
  if ((*(int *)(lVar1 + 0x80) < param_2) && (*(char *)(lVar1 + 10) != '\0')) {
    uVar2 = pagerOpenSavepoint();
    return uVar2;
  }
  return 0;
}

