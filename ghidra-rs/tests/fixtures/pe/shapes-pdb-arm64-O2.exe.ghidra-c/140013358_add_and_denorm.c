
double add_and_denorm(double param_1,double param_2,int param_3)

{
  double dVar1;
  double dVar2;
  
  dVar1 = param_1 + param_2;
  dVar2 = (param_2 - (dVar1 - param_1)) + (param_1 - (dVar1 - (dVar1 - param_1)));
  if ((dVar2 != 0.0) &&
     ((((ulonglong)dVar1 & 1) == 0) != (((uint)((ulonglong)dVar1 >> 0x34) & 0x7ff) + param_3 != 0)))
  {
    dVar1 = (double)((longlong)dVar1 + ((longlong)((ulonglong)dVar2 ^ (ulonglong)dVar1) >> 0x3f) * 2
                    + 1);
  }
  dVar1 = ldexp__func_35(dVar1,param_3);
  return dVar1;
}

