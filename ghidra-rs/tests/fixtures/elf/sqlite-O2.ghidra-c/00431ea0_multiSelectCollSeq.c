
long multiSelectCollSeq(undefined8 param_1,long param_2,int param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  lVar4 = *(long *)(param_2 + 0x50);
  if ((lVar4 == 0) ||
     (((lVar1 = *(long *)(lVar4 + 0x50), lVar1 == 0 ||
       (((lVar2 = *(long *)(lVar1 + 0x50), lVar2 == 0 ||
         (((*(long *)(lVar2 + 0x50) == 0 || (lVar3 = multiSelectCollSeq(), lVar3 == 0)) &&
          ((**(int **)(lVar2 + 0x20) <= param_3 ||
           (lVar3 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                (*(int **)(lVar2 + 0x20) + (long)param_3 * 6 + 2)),
           lVar3 == 0)))))) &&
        ((**(int **)(lVar1 + 0x20) <= param_3 ||
         (lVar3 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                              (*(int **)(lVar1 + 0x20) + (long)param_3 * 6 + 2)),
         lVar3 == 0)))))) &&
      ((**(int **)(lVar4 + 0x20) <= param_3 ||
       (lVar3 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                            (*(int **)(lVar4 + 0x20) + (long)param_3 * 6 + 2)),
       lVar3 == 0)))))) {
    if (param_3 < **(int **)(param_2 + 0x20)) {
      lVar4 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                          (*(int **)(param_2 + 0x20) + (long)param_3 * 6 + 2));
      return lVar4;
    }
    lVar3 = 0;
  }
  return lVar3;
}

