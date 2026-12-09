
int __cdecl FUN_004015c0(int param_1,int param_2,int param_3)

{
  int iVar1;
  
  while( true ) {
    DAT_00405138 = param_3;
    if (param_2 == 0) break;
    param_3 = param_3 + 1;
    iVar1 = param_1 % param_2;
    param_1 = param_2;
    param_2 = iVar1;
  }
  return param_1;
}

