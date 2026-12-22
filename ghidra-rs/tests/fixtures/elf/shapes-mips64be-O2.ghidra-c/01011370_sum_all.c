
int sum_all(long param_1)

{
  int *piVar1;
  int iVar2;
  undefined1 *puVar3;
  undefined1 local_30 [8];
  undefined1 local_28 [40];
  
  if (param_1 < 1) {
    iVar2 = 0;
  }
  else {
    puVar3 = local_30;
    iVar2 = 0;
    do {
      piVar1 = (int *)(puVar3 + -4);
      puVar3 = puVar3 + 8;
      iVar2 = iVar2 + *piVar1;
    } while (puVar3 != local_28 + (ulong)((int)param_1 - 1) * 8);
  }
  return iVar2;
}

