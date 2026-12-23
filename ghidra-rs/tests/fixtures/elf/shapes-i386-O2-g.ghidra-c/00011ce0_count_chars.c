
int count_chars(char *s,char c)

{
  int iVar1;
  char cVar2;
  
                    /* Unresolved local var: int n@[???] */
  cVar2 = *s;
  if (cVar2 == '\0') {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    do {
      s = s + 1;
      iVar1 = iVar1 + (uint)(cVar2 == c);
      cVar2 = *s;
    } while (cVar2 != '\0');
  }
  return iVar1;
}

