
undefined8 sqlite3ColumnExpr_isra_0(long param_1,ushort param_2)

{
  int *piVar1;
  
  if ((((param_2 == 0) || (*(char *)(param_1 + 0x3f) != '\0')) ||
      (piVar1 = *(int **)(param_1 + 0x50), piVar1 == (int *)0x0)) || (*piVar1 < (int)(uint)param_2))
  {
    return 0;
  }
  return *(undefined8 *)(piVar1 + (long)(int)(param_2 - 1) * 6 + 2);
}

