
void FUN_140027c30(ulonglong param_1,ulonglong param_2)

{
  code *pcVar1;
  
  if ((longlong)((param_1 ^ param_2 + param_1) & (param_2 ^ param_2 + param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

