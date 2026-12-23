
c_char * sqlite3_uri_parameter(long param_1,char *param_2)

{
  c_char cVar1;
  int iVar2;
  usize uVar3;
  c_char *pcVar4;
  
  if ((param_1 != 0) && (param_2 != (char *)0x0)) {
    for (param_1 = param_1 + 1;
        (((*(char *)(param_1 + -2) != '\0' || (*(char *)(param_1 + -3) != '\0')) ||
         (*(char *)(param_1 + -4) != '\0')) || (*(char *)(param_1 + -5) != '\0'));
        param_1 = param_1 + -1) {
    }
    uVar3 = strlen((c_char *)(param_1 + -1));
    pcVar4 = (c_char *)(param_1 + (uVar3 & 0x3fffffff));
    cVar1 = *pcVar4;
    while (cVar1 != 0) {
      iVar2 = strcmp((char *)pcVar4,param_2);
      uVar3 = strlen(pcVar4);
      pcVar4 = pcVar4 + (uVar3 & 0x3fffffff) + 1;
      if (iVar2 == 0) {
        return pcVar4;
      }
      uVar3 = strlen(pcVar4);
      pcVar4 = pcVar4 + (uVar3 & 0x3fffffff) + 1;
      cVar1 = *pcVar4;
    }
  }
  return (c_char *)0x0;
}

