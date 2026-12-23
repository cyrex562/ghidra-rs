
int __cdecl __mulosi4(int param_1,int param_2,int *param_3)

{
  int iVar1;
  
  *param_3 = 0;
  iVar1 = (int)((longlong)param_1 * (longlong)param_2);
  if ((param_1 < 0 && SBORROW4(0,param_2)) ||
     ((longlong)iVar1 != (longlong)param_1 * (longlong)param_2)) {
    *param_3 = 1;
  }
  return iVar1;
}

