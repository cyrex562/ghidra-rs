
int __cdecl dispatch(int param_1,int param_2,int param_3)

{
  int iVar1;
  
  if ((uint)param_1 < 3) {
    iVar1 = (*op_table[param_1])(param_2,param_3);
    return iVar1;
  }
  return 0;
}

