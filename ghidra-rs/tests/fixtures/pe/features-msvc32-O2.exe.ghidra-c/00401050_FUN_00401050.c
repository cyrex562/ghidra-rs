
void __cdecl FUN_00401050(int param_1,int param_2)

{
  while (param_1 != 0) {
    if (param_2 == 0) {
      param_2 = 1;
      param_1 = param_1 + -1;
    }
    else {
      param_2 = FUN_00401050(param_1,param_2 + -1);
      param_1 = param_1 + -1;
    }
  }
  return;
}

