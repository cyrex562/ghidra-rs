
float10 __cdecl
FUN_00401170(int param_1,int param_2,uint param_3,undefined4 param_4,float param_5,double param_6)

{
  double dVar1;
  double dVar2;
  
  dVar1 = (double)param_1 + (double)param_2 + *(double *)(&DAT_00404200 + (param_2 >> 0x1f) * -8);
  dVar2 = dVar1;
  FUN_00402ec0(param_3);
  return (float10)(((double)param_5 + dVar1 + dVar2) - (double)(float)param_6);
}

