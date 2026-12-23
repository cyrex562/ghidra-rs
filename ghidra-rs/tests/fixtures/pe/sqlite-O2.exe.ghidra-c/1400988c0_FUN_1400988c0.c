
longlong FUN_1400988c0(longlong param_1,longlong param_2)

{
  int *piVar1;
  char *pcVar2;
  longlong lVar3;
  
  if ((((((*(longlong *)(param_1 + 0x30) != 0) || (**(int **)(param_1 + 0x20) != 1)) ||
        (piVar1 = *(int **)(param_1 + 0x28), *piVar1 != 1)) ||
       ((*(longlong *)(piVar1 + 0xc) != 0 || (*(int *)(param_2 + 0x38) != 1)))) ||
      ((*(char *)(*(longlong *)(piVar1 + 10) + 0x3f) != '\0' ||
       ((pcVar2 = *(char **)(*(int **)(param_1 + 0x20) + 2), *pcVar2 != -0x59 ||
        (*(longlong *)(pcVar2 + 0x38) != param_2)))))) ||
     ((*(byte *)(*(longlong *)(*(longlong *)(param_2 + 0x30) + 8) + 5) & 1) == 0)) {
    return 0;
  }
  lVar3 = 0;
  if ((*(uint *)(pcVar2 + 4) & 0x1000002) == 0) {
    lVar3 = *(longlong *)(piVar1 + 10);
  }
  return lVar3;
}

