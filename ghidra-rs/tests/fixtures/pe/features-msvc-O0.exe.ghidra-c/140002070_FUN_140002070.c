
double FUN_140002070(undefined *param_1,double param_2)

{
  double dVar1;
  double dVar2;
  
  dVar1 = (double)(*(code *)param_1)(param_2);
  dVar2 = (double)(*(code *)param_1)(param_2 * 2.0);
  return dVar1 + dVar2;
}

