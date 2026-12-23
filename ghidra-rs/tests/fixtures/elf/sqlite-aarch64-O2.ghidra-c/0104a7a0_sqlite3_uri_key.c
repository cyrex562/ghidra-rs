
c_char * sqlite3_uri_key(long param_1,int param_2)

{
  bool bVar1;
  bool bVar2;
  usize uVar3;
  usize uVar4;
  c_char *pcVar5;
  c_char cVar6;
  c_char *s;
  
  pcVar5 = (c_char *)0x0;
  if ((param_1 != 0) && (-1 < param_2)) {
    for (param_1 = param_1 + 1;
        (((*(char *)(param_1 + -2) != '\0' || (*(char *)(param_1 + -3) != '\0')) ||
         (*(char *)(param_1 + -4) != '\0')) || (*(char *)(param_1 + -5) != '\0'));
        param_1 = param_1 + -1) {
    }
    uVar3 = strlen((c_char *)(param_1 + -1));
    s = (c_char *)(param_1 + (uVar3 & 0x3fffffff));
    cVar6 = *s;
    if ((cVar6 != 0) && (0 < param_2)) {
      do {
        uVar3 = strlen(s);
        uVar4 = strlen(s + (uVar3 & 0x3fffffff) + 1);
        s = s + (uVar3 & 0x3fffffff) + 1 + (uVar4 & 0x3fffffff) + 1;
        cVar6 = *s;
        bVar1 = param_2 != 0;
        bVar2 = param_2 != 1;
        param_2 = param_2 + -1;
      } while ((cVar6 != 0 && bVar1) && (cVar6 == 0 || bVar2));
    }
    pcVar5 = (c_char *)0x0;
    if (cVar6 != 0) {
      pcVar5 = s;
    }
  }
  return pcVar5;
}

