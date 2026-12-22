
undefined4 vdbePmaWriterFinish(undefined1 (*param_1) [16],long *param_2)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  long lVar4;
  long lVar5;
  
  lVar5 = *(long *)(*param_1 + 8);
  iVar1 = *(int *)(param_1[1] + 8);
  lVar4 = (long)iVar1;
  if (((*(int *)*param_1 == 0) && (lVar5 != 0)) && (iVar2 = *(int *)(param_1[1] + 4), iVar2 < iVar1)
     ) {
    uVar3 = (**(code **)(**(long **)(param_1[2] + 8) + 0x18))
                      (*(long **)(param_1[2] + 8),lVar5 + iVar2,iVar1 - iVar2,
                       *(long *)param_1[2] + (long)iVar2);
    lVar4 = (long)*(int *)(param_1[1] + 8);
    lVar5 = *(long *)(*param_1 + 8);
    *(undefined4 *)*param_1 = uVar3;
  }
  *param_2 = lVar4 + *(long *)param_1[2];
  sqlite3_free(lVar5);
  *param_1 = (undefined1  [16])0x0;
  param_1[1] = (undefined1  [16])0x0;
  param_1[2] = (undefined1  [16])0x0;
  return *(undefined4 *)*param_1;
}

