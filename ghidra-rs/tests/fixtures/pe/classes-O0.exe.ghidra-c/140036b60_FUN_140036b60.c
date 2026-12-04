
longlong FUN_140036b60(ulonglong *param_1)

{
  code *pcVar1;
  ulonglong uVar2;
  
  uVar2 = (longlong)param_1[1] >> 0x3f;
  if ((longlong)(((param_1[1] ^ uVar2) - uVar2) - (ulonglong)((*param_1 ^ uVar2) < uVar2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return (*param_1 ^ uVar2) - uVar2;
}

