
uchar * __cdecl __strcpy_chk(uchar *param_1,uchar *param_2,uint param_3)

{
  code *pcVar1;
  uint uVar2;
  
  if (param_3 == 0) {
    uVar2 = 0;
LAB_004034b4:
    if (uVar2 != param_3) {
      param_1[uVar2] = '\0';
      return param_1;
    }
  }
  else {
    uVar2 = 0;
    do {
      if (param_2[uVar2] == '\0') goto LAB_004034b4;
      param_1[uVar2] = param_2[uVar2];
      uVar2 = uVar2 + 1;
    } while (param_3 != uVar2);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

