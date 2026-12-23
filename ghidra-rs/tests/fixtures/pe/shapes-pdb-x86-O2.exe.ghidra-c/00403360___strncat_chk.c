
uchar * __cdecl __strncat_chk(uchar *param_1,uchar *param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  
  if (param_4 != 0) {
    iVar3 = 0;
    uVar4 = param_4;
    do {
      if (param_1[iVar3] == '\0') {
        if (param_3 == 0) {
          uVar4 = 0;
          goto LAB_004033d1;
        }
        uVar2 = 1;
        goto LAB_004033a0;
      }
      iVar3 = iVar3 + 1;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
  goto LAB_0040338a;
  while( true ) {
    param_1[uVar4 + iVar3 + -1] = param_2[uVar4 - 1];
    if (((iVar3 - param_4) + uVar4 == 0) || (uVar2 = uVar4 + 1, param_3 <= uVar4)) break;
LAB_004033a0:
    uVar4 = uVar2;
    if (param_2[uVar4 - 1] == '\0') {
      uVar4 = uVar4 - 1;
      goto LAB_004033d1;
    }
  }
  if ((iVar3 - param_4) + uVar4 + 1 != 1) {
LAB_004033d1:
    param_1[uVar4 + iVar3] = '\0';
    return param_1;
  }
LAB_0040338a:
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

