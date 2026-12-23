
uchar * __cdecl __strncpy_chk(uchar *param_1,uchar *param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  uchar *puVar4;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  if (param_3 == 0) {
    uVar3 = 0;
LAB_00403464:
    iVar2 = param_3 - uVar3;
    if (uVar3 <= param_3 && iVar2 != 0) {
      puVar4 = param_1 + uVar3;
      do {
        *puVar4 = '\0';
        puVar4 = puVar4 + 1;
        iVar2 = iVar2 + -1;
      } while (iVar2 != 0);
    }
  }
  else {
    uVar3 = 0;
    do {
      if (param_2[uVar3] == '\0') goto LAB_00403464;
      param_1[uVar3] = param_2[uVar3];
      uVar3 = uVar3 + 1;
    } while (param_3 != uVar3);
  }
  return param_1;
}

