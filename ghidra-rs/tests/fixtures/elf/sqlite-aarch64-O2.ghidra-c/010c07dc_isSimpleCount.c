
long isSimpleCount(long param_1,long param_2)

{
  int *piVar1;
  long lVar2;
  char *pcVar3;
  
  if ((((((*(long *)(param_1 + 0x30) != 0) || (**(int **)(param_1 + 0x20) != 1)) ||
        (piVar1 = *(int **)(param_1 + 0x28), *piVar1 != 1)) ||
       ((*(long *)(piVar1 + 0xc) != 0 || (*(int *)(param_2 + 0x38) != 1)))) ||
      ((lVar2 = *(long *)(piVar1 + 10), *(char *)(lVar2 + 0x3f) != '\0' ||
       ((pcVar3 = *(char **)(*(int **)(param_1 + 0x20) + 2), *pcVar3 != -0x59 ||
        (*(long *)(pcVar3 + 0x38) != param_2)))))) ||
     ((*(byte *)(*(long *)(*(long *)(param_2 + 0x30) + 8) + 5) & 1) == 0)) {
    return 0;
  }
  if ((*(uint *)(pcVar3 + 4) & 0x1000002) != 0) {
    lVar2 = 0;
  }
  return lVar2;
}

