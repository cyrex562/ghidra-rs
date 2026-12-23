
int FUN_004010f4(char *param_1,char param_2)

{
  int iVar1;
  char cVar2;
  
  if (*param_1 == '\0') {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    cVar2 = *param_1;
    do {
      param_1 = param_1 + 1;
      if (cVar2 == param_2) {
        iVar1 = iVar1 + 1;
      }
      cVar2 = *param_1;
    } while (*param_1 != '\0');
  }
  return iVar1;
}

