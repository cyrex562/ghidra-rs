
int __mulosi4(int param_1,int param_2,int *param_3)

{
  int iVar1;
  
  iVar1 = (int)((longlong)param_2 * (longlong)param_1);
  *param_3 = (uint)((longlong)param_2 * (longlong)param_1 != (longlong)iVar1);
  return iVar1;
}

