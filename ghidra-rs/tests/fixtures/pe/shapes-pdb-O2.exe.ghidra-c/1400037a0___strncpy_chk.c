
uchar * __cdecl __strncpy_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  uchar *puVar1;
  code *pcVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  uVar3 = 0;
  if (param_3 == 0) {
LAB_1400037c9:
    uVar4 = uVar3 - param_3;
    if (uVar3 < param_3) {
      uVar5 = (int)param_3 - (int)uVar3 & 7;
      uVar6 = (ulonglong)uVar5;
      if (uVar5 != 0) {
        do {
          param_1[uVar3] = '\0';
          uVar3 = uVar3 + 1;
          uVar6 = uVar6 - 1;
        } while (uVar6 != 0);
      }
      if (uVar4 < 0xfffffffffffffff9) {
        do {
          puVar1 = param_1 + uVar3;
          puVar1[0] = '\0';
          puVar1[1] = '\0';
          puVar1[2] = '\0';
          puVar1[3] = '\0';
          puVar1[4] = '\0';
          puVar1[5] = '\0';
          puVar1[6] = '\0';
          puVar1[7] = '\0';
          uVar3 = uVar3 + 8;
        } while (param_3 != uVar3);
      }
    }
  }
  else {
    do {
      if (param_2[uVar3] == '\0') goto LAB_1400037c9;
      param_1[uVar3] = param_2[uVar3];
      uVar3 = uVar3 + 1;
    } while (param_3 != uVar3);
  }
  return param_1;
}

