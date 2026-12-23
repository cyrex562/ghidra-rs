
int __cdecl __subvsi3(int param_1,int param_2)

{
  code *pcVar1;
  
  if (((param_1 ^ param_1 - param_2) & (param_2 ^ param_1)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return param_1 - param_2;
}

