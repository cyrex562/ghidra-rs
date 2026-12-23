
uchar * __cdecl __strncat_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  code *pcVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulong64 uVar4;
  ulonglong uVar5;
  
  if (param_4 != 0) {
    lVar3 = 0;
    uVar4 = param_4;
    do {
      if (param_1[lVar3] == '\0') {
        if (param_3 == 0) {
          uVar5 = 0;
          goto LAB_14000371f;
        }
        uVar2 = 1;
        goto LAB_1400036e0;
      }
      lVar3 = lVar3 + 1;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
  goto LAB_1400036c0;
  while( true ) {
    param_1[uVar5 + lVar3 + -1] = param_2[uVar5 - 1];
    if (((lVar3 - param_4) + uVar5 == 0) || (uVar2 = uVar5 + 1, param_3 <= uVar5)) break;
LAB_1400036e0:
    uVar5 = uVar2;
    if (param_2[uVar5 - 1] == '\0') {
      uVar5 = uVar5 - 1;
      goto LAB_14000371f;
    }
  }
  if ((lVar3 - param_4) + uVar5 + 1 != 1) {
LAB_14000371f:
    param_1[uVar5 + lVar3] = '\0';
    return param_1;
  }
LAB_1400036c0:
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

