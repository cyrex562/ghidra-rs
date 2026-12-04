
int count_chars(char *param_1,char param_2)

{
  char cVar1;
  int iVar2;
  
  iVar2 = 0;
  cVar1 = *param_1;
  while (cVar1 != '\0') {
    param_1 = param_1 + 1;
    iVar2 = iVar2 + (uint)(param_2 == cVar1);
    cVar1 = *param_1;
  }
  return iVar2;
}

