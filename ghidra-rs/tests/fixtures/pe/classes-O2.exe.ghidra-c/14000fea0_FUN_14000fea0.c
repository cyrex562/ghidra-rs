
longlong FUN_14000fea0(longlong param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  code *pcVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  uVar2 = 0;
  if (param_3 == 0) {
LAB_14000fec9:
    uVar3 = uVar2 - param_3;
    if (uVar2 < param_3) {
      uVar4 = (int)param_3 - (int)uVar2 & 7;
      uVar5 = (ulonglong)uVar4;
      if (uVar4 != 0) {
        do {
          *(undefined1 *)(param_1 + uVar2) = 0;
          uVar2 = uVar2 + 1;
          uVar5 = uVar5 - 1;
        } while (uVar5 != 0);
      }
      if (uVar3 < 0xfffffffffffffff9) {
        do {
          *(undefined8 *)(param_1 + uVar2) = 0;
          uVar2 = uVar2 + 8;
        } while (param_3 != uVar2);
      }
    }
  }
  else {
    do {
      if (*(char *)(param_2 + uVar2) == '\0') goto LAB_14000fec9;
      *(char *)(param_1 + uVar2) = *(char *)(param_2 + uVar2);
      uVar2 = uVar2 + 1;
    } while (param_3 != uVar2);
  }
  return param_1;
}

