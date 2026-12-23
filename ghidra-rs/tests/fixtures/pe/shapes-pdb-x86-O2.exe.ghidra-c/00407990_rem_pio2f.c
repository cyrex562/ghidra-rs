
int __cdecl rem_pio2f(float param_1,double *param_2)

{
  __const_f64 _Var1;
  float fVar2;
  int iVar3;
  double *in_ECX;
  double *pdVar4;
  float in_XMM0_Da;
  double dVar5;
  double dVar6;
  double dVar7;
  int in_stack_ffffffe0;
  uint in_stack_ffffffe4;
  
  fVar2 = ABS(in_XMM0_Da);
  if ((uint)fVar2 < 0x4dc90fdb) {
    dVar6 = (double)in_XMM0_Da;
    dVar5 = dVar6 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar3 = (int)dVar5;
    dVar7 = dVar5 * -1.5893254773528196e-08 + dVar5 * -1.5707963109016418 + dVar6;
    *in_ECX = dVar7;
    if (-0.7853981852531433 <= dVar7) {
      if (dVar7 <= 0.7853981852531433) {
        return iVar3;
      }
      dVar5 = dVar5 + 1.0;
      iVar3 = iVar3 + 1;
    }
    else {
      dVar5 = dVar5 + -1.0;
      iVar3 = iVar3 + -1;
    }
    *in_ECX = dVar5 * -1.5893254773528196e-08 + dVar6 + dVar5 * -1.5707963109016418;
  }
  else if ((uint)fVar2 < 0x7f800000) {
    pdVar4 = (double *)(((uint)fVar2 >> 0x17) - 0x96);
    dVar5 = (double)(float)((int)fVar2 + (int)pdVar4 * -0x800000);
    _Var1.len = 1;
    _Var1.ptr = pdVar4;
    iVar3 = rem_pio2_large(_Var1,(__f64)((longlong)dVar5 << 0x20),(int)((ulonglong)dVar5 >> 0x20),
                           in_stack_ffffffe0,in_stack_ffffffe4);
    if ((int)in_XMM0_Da < 0) {
      iVar3 = -iVar3;
      *in_ECX = -(double)CONCAT44(in_stack_ffffffe4,in_stack_ffffffe0);
    }
    else {
      *in_ECX = (double)CONCAT44(in_stack_ffffffe4,in_stack_ffffffe0);
    }
  }
  else {
    iVar3 = 0;
    *in_ECX = (double)(in_XMM0_Da - in_XMM0_Da);
  }
  return iVar3;
}

