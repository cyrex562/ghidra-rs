
int __cdecl count_chars(char *param_1,char param_2)

{
  int iVar1;
  char cVar2;
  
                    /* 0x1160  7  count_chars */
  cVar2 = *param_1;
  if (cVar2 == '\0') {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    do {
      param_1 = param_1 + 1;
      iVar1 = iVar1 + (uint)(cVar2 == param_2);
      cVar2 = *param_1;
    } while (cVar2 != '\0');
  }
  return iVar1;
}

