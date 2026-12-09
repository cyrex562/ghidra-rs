
float10 __cdecl
FUN_00401fe0(int param_1,int param_2,uint param_3,undefined4 param_4,float param_5,double param_6)

{
  double dVar1;
  double dVar2;
  
  dVar1 = (double)param_2 + *(double *)(&DAT_004042d0 + (param_2 >> 0x1f) * -8);
  dVar2 = (double)param_1 + dVar1;
  FUN_00402830(param_3);
  return (float10)((dVar2 + dVar1 + (double)param_5) - (double)(float)param_6);
}

