
longlong FUN_140003f80(longlong param_1,longlong param_2,longlong param_3)

{
  longlong lVar1;
  code *pcVar2;
  longlong lVar3;
  longlong lVar4;
  
  if (param_3 != 0) {
    lVar3 = 0;
    do {
      if (*(char *)(param_1 + lVar3) == '\0') {
        lVar4 = 0;
        do {
          if (*(char *)(param_2 + lVar4) == '\0') {
            *(undefined1 *)(lVar3 + param_1 + lVar4) = 0;
            return param_1;
          }
          *(char *)(param_1 + lVar4 + lVar3) = *(char *)(param_2 + lVar4);
          lVar1 = (lVar3 - param_3) + lVar4;
          lVar4 = lVar4 + 1;
        } while (lVar1 != -1);
        break;
      }
      lVar3 = lVar3 + 1;
    } while (lVar3 != param_3);
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

