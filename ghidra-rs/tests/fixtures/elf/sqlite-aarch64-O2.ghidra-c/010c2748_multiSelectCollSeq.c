
long multiSelectCollSeq(undefined8 param_1,long param_2,int param_3)

{
  long lVar1;
  
  if ((*(long *)(param_2 + 0x50) == 0) ||
     (lVar1 = multiSelectCollSeq(param_1,*(long *)(param_2 + 0x50),param_3), lVar1 == 0)) {
    if (param_3 < **(int **)(param_2 + 0x20)) {
      lVar1 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                          (*(int **)(param_2 + 0x20) + (long)param_3 * 6 + 2));
      return lVar1;
    }
    lVar1 = 0;
  }
  return lVar1;
}

