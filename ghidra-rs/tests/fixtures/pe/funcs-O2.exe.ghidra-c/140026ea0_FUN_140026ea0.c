
int FUN_140026ea0(int param_1)

{
  code *pcVar1;
  
  if (SBORROW4(0,param_1)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return -param_1;
}

