
int __cdecl __absvsi2(int param_1)

{
  code *pcVar1;
  int iVar2;
  
  iVar2 = -param_1;
  if (-param_1 < 0) {
    iVar2 = param_1;
  }
  if (iVar2 < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar2;
}

