
uchar * __cdecl __strcat_chk(uchar *param_1,uchar *param_2,uint param_3)

{
  code *pcVar1;
  uchar *puVar2;
  int iVar3;
  bool bVar4;
  
  if (param_3 != 0) {
    puVar2 = param_1;
    do {
      if (*param_1 == '\0') {
        iVar3 = 0;
        do {
          if (param_2[iVar3] == '\0') {
            param_1[iVar3] = '\0';
            return puVar2;
          }
          param_1[iVar3] = param_2[iVar3];
          bVar4 = param_3 - 1 != iVar3;
          iVar3 = iVar3 + 1;
        } while (bVar4);
        break;
      }
      param_1 = param_1 + 1;
      param_3 = param_3 - 1;
    } while (param_3 != 0);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

