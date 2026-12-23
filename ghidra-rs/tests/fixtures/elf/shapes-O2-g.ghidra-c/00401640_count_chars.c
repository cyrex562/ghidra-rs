
int count_chars(char *s,char c)

{
  char cVar1;
  int iVar2;
  
  iVar2 = 0;
  cVar1 = *s;
  while (cVar1 != '\0') {
    s = s + 1;
    iVar2 = iVar2 + (uint)(c == cVar1);
    cVar1 = *s;
  }
  return iVar2;
}

