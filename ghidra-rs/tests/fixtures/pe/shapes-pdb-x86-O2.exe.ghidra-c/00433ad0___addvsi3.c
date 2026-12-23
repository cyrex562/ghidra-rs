
int __cdecl __addvsi3(int param_1,int param_2)

{
  uint uVar1;
  code *pcVar2;
  
  uVar1 = param_2 + param_1;
  if ((int)((param_1 ^ uVar1) & (param_2 ^ uVar1)) < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar1;
}

