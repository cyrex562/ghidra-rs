
void __cdecl FUN_004019b0(int param_1,int param_2)

{
  int iVar1;
  
  if (param_1 != 0) {
    if (param_2 == 0) {
      FUN_004019b0(param_1 + -1,1);
    }
    else {
      iVar1 = FUN_004019b0(param_1,param_2 + -1);
      FUN_004019b0(param_1 + -1,iVar1);
    }
  }
  return;
}

