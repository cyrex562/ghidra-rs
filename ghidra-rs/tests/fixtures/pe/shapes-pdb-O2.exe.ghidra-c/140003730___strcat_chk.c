
uchar * __cdecl __strcat_chk(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  longlong lVar1;
  code *pcVar2;
  ulong64 uVar3;
  longlong lVar4;
  
  if (param_3 != 0) {
    uVar3 = 0;
    do {
      if (param_1[uVar3] == '\0') {
        lVar4 = 0;
        do {
          if (param_2[lVar4] == '\0') {
            param_1[uVar3 + lVar4] = '\0';
            return param_1;
          }
          param_1[uVar3 + lVar4] = param_2[lVar4];
          lVar1 = (uVar3 - param_3) + lVar4;
          lVar4 = lVar4 + 1;
        } while (lVar1 != -1);
        break;
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 != param_3);
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

