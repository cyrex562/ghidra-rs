
void FUN_140027c50(uint param_1,uint param_2)

{
  code *pcVar1;
  
  if ((int)((param_1 ^ param_2 + param_1) & (param_2 ^ param_2 + param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

