
longlong FUN_1400127b0(longlong param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  char cVar1;
  code *pcVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  
  if (param_4 != 0) {
    lVar4 = 0;
    lVar5 = param_4;
    do {
      if (*(char *)(param_1 + lVar4) == '\0') {
        if (param_3 == 0) {
          uVar6 = 0;
          goto LAB_14001282f;
        }
        uVar3 = 1;
        goto LAB_1400127f0;
      }
      lVar4 = lVar4 + 1;
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  goto LAB_1400127d0;
  while( true ) {
    *(char *)(param_1 + lVar4 + -1 + uVar6) = cVar1;
    if (((lVar4 - param_4) + uVar6 == 0) || (uVar3 = uVar6 + 1, param_3 <= uVar6)) break;
LAB_1400127f0:
    uVar6 = uVar3;
    cVar1 = *(char *)(param_2 + -1 + uVar6);
    if (cVar1 == '\0') {
      uVar6 = uVar6 - 1;
      goto LAB_14001282f;
    }
  }
  if ((lVar4 - param_4) + uVar6 + 1 != 1) {
LAB_14001282f:
    *(undefined1 *)(param_1 + lVar4 + uVar6) = 0;
    return param_1;
  }
LAB_1400127d0:
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

