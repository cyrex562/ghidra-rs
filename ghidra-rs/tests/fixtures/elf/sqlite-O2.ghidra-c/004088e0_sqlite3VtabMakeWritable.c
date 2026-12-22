
void sqlite3VtabMakeWritable(undefined8 *param_1,long param_2)

{
  int iVar1;
  long *plVar2;
  long *plVar3;
  long lVar4;
  undefined8 *puVar5;
  
  puVar5 = (undefined8 *)param_1[0x14];
  if ((undefined8 *)param_1[0x14] == (undefined8 *)0x0) {
    puVar5 = param_1;
  }
  iVar1 = *(int *)(puVar5 + 0x22);
  plVar2 = (long *)puVar5[0x2d];
  if (0 < iVar1) {
    plVar3 = plVar2;
    do {
      if (*plVar3 == param_2) {
        return;
      }
      plVar3 = plVar3 + 1;
    } while (plVar2 + iVar1 != plVar3);
  }
  lVar4 = sqlite3Realloc(plVar2,(long)(iVar1 * 8 + 8));
  if (lVar4 == 0) {
    sqlite3OomFault(*puVar5);
    return;
  }
  puVar5[0x2d] = lVar4;
  iVar1 = *(int *)(puVar5 + 0x22);
  *(int *)(puVar5 + 0x22) = iVar1 + 1;
  *(long *)(lVar4 + (long)iVar1 * 8) = param_2;
  return;
}

