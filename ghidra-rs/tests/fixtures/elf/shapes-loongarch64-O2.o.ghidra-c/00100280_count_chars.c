
long count_chars(char *param_1,char param_2)

{
  long lVar1;
  char cVar2;
  
  if (*param_1 == '\0') {
    return 0;
  }
  lVar1 = 0;
  cVar2 = *param_1;
  do {
    param_1 = param_1 + 1;
    lVar1 = (long)(int)((int)lVar1 + (uint)(cVar2 == param_2));
    cVar2 = *param_1;
  } while (*param_1 != '\0');
  return lVar1;
}

