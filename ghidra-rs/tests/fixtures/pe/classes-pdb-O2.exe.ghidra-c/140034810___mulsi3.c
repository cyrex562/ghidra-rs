
int __cdecl __mulsi3(int param_1,int param_2)

{
  int iVar1;
  
  iVar1 = 0;
  for (; param_1 != 0; param_1 = (uint)param_1 >> 1) {
    iVar1 = iVar1 + (-(param_1 & 1U) & param_2);
    param_2 = param_2 * 2;
  }
  return iVar1;
}

