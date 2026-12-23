
double __cdecl add_and_denorm(double param_1,double param_2,int param_3)

{
  int in_ECX;
  int iVar1;
  double in_XMM0_Qa;
  double dVar2;
  double in_XMM1_Qa;
  undefined8 in_XMM1_Qb;
  undefined1 auVar3 [16];
  double in_stack_ffffffe8;
  int in_stack_fffffff0;
  
  dVar2 = in_XMM0_Qa + in_XMM1_Qa;
  auVar3._0_8_ = (in_XMM1_Qa - (dVar2 - in_XMM0_Qa)) + (in_XMM0_Qa - (dVar2 - (dVar2 - in_XMM0_Qa)))
  ;
  auVar3._8_8_ = in_XMM1_Qb;
  if ((auVar3._0_8_ != 0.0) || (NAN(auVar3._0_8_))) {
    iVar1 = ((uint)((ulonglong)dVar2 >> 0x34) & 0x7ff) + in_ECX;
    in_stack_ffffffe8 = dVar2;
    if ((((ulonglong)dVar2 & 1) == 0) != (iVar1 != 0)) {
      movmskpd(iVar1,auVar3);
    }
  }
  dVar2 = ldexp__func_38(in_stack_ffffffe8,in_stack_fffffff0);
  return dVar2;
}

