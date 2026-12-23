
int count_chars(char *param_1,char param_2)

{
  bool bVar1;
  int iVar2;
  char cVar3;
  
                    /* 0x1108  7  count_chars */
  cVar3 = *param_1;
  if (cVar3 == '\0') {
    return 0;
  }
  iVar2 = 0;
  do {
    param_1 = param_1 + 1;
    bVar1 = cVar3 == param_2;
    cVar3 = *param_1;
    if (bVar1) {
      iVar2 = iVar2 + 1;
    }
  } while (cVar3 != '\0');
  return iVar2;
}

