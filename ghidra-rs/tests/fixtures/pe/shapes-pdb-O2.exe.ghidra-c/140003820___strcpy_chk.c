
uchar * __cdecl __strcpy_chk(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  code *pcVar1;
  ulong64 uVar2;
  
  uVar2 = 0;
  if (param_3 == 0) {
LAB_140003849:
    if (uVar2 != param_3) {
      param_1[uVar2] = '\0';
      return param_1;
    }
  }
  else {
    do {
      if (param_2[uVar2] == '\0') goto LAB_140003849;
      param_1[uVar2] = param_2[uVar2];
      uVar2 = uVar2 + 1;
    } while (param_3 != uVar2);
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

