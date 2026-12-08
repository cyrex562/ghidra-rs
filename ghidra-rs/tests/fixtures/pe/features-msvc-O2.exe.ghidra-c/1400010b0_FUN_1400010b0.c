
double FUN_1400010b0(undefined *param_1,double param_2)

{
  double dVar1;
  double dVar2;
  
  dVar1 = (double)(*(code *)param_1)(param_2);
  dVar2 = (double)(*(code *)param_1)(param_2 + param_2);
  return dVar2 + dVar1;
}

