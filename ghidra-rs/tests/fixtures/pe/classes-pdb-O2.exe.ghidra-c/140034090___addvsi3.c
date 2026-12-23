
int __cdecl __addvsi3(int param_1,int param_2)

{
  code *pcVar1;
  uint uVar2;
  
  uVar2 = param_2 + param_1;
  if ((int)((param_1 ^ uVar2) & (param_2 ^ uVar2)) < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

