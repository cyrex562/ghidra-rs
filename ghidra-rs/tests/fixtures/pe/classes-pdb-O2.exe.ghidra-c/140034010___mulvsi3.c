
int __cdecl __mulvsi3(int param_1,int param_2)

{
  code *pcVar1;
  int iVar2;
  
  iVar2 = (int)((longlong)param_2 * (longlong)param_1);
  if ((longlong)iVar2 != (longlong)param_2 * (longlong)param_1) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar2;
}

