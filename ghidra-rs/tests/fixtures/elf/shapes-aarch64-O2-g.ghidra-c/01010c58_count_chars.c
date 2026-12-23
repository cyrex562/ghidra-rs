
int count_chars(char *s,char c)

{
  bool bVar1;
  int iVar2;
  char cVar3;
  
                    /* Unresolved local var: int n@[???] */
  cVar3 = *s;
  if (cVar3 == '\0') {
    return 0;
  }
  iVar2 = 0;
  do {
    s = s + 1;
    bVar1 = cVar3 == c;
    cVar3 = *s;
    if (bVar1) {
      iVar2 = iVar2 + 1;
    }
  } while (cVar3 != '\0');
  return iVar2;
}

