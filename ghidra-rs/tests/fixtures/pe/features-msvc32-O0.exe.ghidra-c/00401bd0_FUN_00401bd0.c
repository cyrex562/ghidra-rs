
float10 __cdecl FUN_00401bd0(undefined *param_1,double param_2)

{
  float10 fVar1;
  float10 fVar2;
  
  fVar1 = (float10)(*(code *)param_1)(param_2);
  fVar2 = (float10)(*(code *)param_1)(param_2 * 2.0);
  return (float10)((double)fVar1 + (double)fVar2);
}

