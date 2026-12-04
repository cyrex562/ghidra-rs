
void FUN_140036a60(int param_1,int param_2)

{
  code *pcVar1;
  
  if ((longlong)(int)((longlong)param_2 * (longlong)param_1) !=
      (longlong)param_2 * (longlong)param_1) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

