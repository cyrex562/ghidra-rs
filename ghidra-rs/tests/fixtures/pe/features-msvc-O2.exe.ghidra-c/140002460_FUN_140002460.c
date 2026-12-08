
int FUN_140002460(char *param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = 0;
  iVar3 = iVar1;
  iVar2 = 0;
  if (*param_1 != '\0') {
    do {
      iVar3 = iVar2;
      if (*param_1 == ' ') {
        iVar1 = 0;
      }
      else if (iVar1 == 0) {
        iVar1 = 1;
        iVar3 = iVar2 + 1;
      }
      param_1 = param_1 + 1;
      iVar2 = iVar3;
    } while (*param_1 != '\0');
  }
  return iVar3;
}

