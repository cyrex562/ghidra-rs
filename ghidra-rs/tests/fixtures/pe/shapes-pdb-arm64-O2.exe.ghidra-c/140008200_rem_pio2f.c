
int rem_pio2f(float param_1,double *param_2)

{
  float fVar1;
  uint uVar2;
  int in_w5;
  ulong64 in_x6;
  int iVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  __const_f64 _Var7;
  __f64 _Var8;
  double local_30;
  double local_28;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar6 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
    iVar3 = (int)dVar5;
    *param_2 = dVar6;
    if (-0.7853981852531433 <= dVar6) {
      if (dVar6 <= 0.7853981852531433) {
        return iVar3;
      }
      dVar6 = 1.0;
      iVar3 = iVar3 + 1;
    }
    else {
      dVar6 = -1.0;
      iVar3 = iVar3 + -1;
    }
    *param_2 = dVar4 + (dVar5 + dVar6) * -1.5707963109016418 +
               (dVar5 + dVar6) * -1.5893254773528196e-08;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    uVar2 = ((uint)fVar1 >> 0x17) - 0x96;
    _Var8.ptr = (double *)(ulonglong)uVar2;
    local_30 = (double)(float)((int)fVar1 + uVar2 * -0x800000);
    _Var7.len = (ulong64)&local_28;
    _Var7.ptr = &local_30;
    _Var8.len = 1;
    iVar3 = rem_pio2_large(_Var7,_Var8,0,in_w5,in_x6);
    if ((int)param_1 < 0) {
      local_28 = -local_28;
      iVar3 = -iVar3;
    }
    *param_2 = local_28;
  }
  else {
    iVar3 = 0;
    *param_2 = (double)(param_1 - param_1);
  }
  return iVar3;
}

