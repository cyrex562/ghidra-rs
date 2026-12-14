
int sum_all(int param_1)

{
  int *piVar1;
  int iVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined1 local_res8 [8];
  
  if (param_1 < 1) {
    iVar2 = 0;
  }
  else {
    puVar3 = local_res8;
    puVar4 = puVar3 + param_1 * 4;
    iVar2 = 0;
    do {
      piVar1 = (int *)(puVar3 + -4);
      puVar3 = puVar3 + 4;
      iVar2 = *piVar1 + iVar2;
    } while (puVar3 != puVar4);
  }
  return iVar2;
}

