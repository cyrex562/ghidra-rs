
int __cdecl rem_pio2f(float param_1,double *param_2)

{
  float fVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  __f64 local_28;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar3 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar2 = (int)dVar3;
    dVar5 = dVar3 * -1.5893254773528196e-08 + dVar3 * -1.5707963109016418 + dVar4;
    *param_2 = dVar5;
    if (-0.7853981852531433 <= dVar5) {
      if (dVar5 <= 0.7853981852531433) {
        return iVar2;
      }
      dVar3 = dVar3 + 1.0;
      iVar2 = iVar2 + 1;
    }
    else {
      dVar3 = dVar3 + -1.0;
      iVar2 = iVar2 + -1;
    }
    *param_2 = dVar3 * -1.5893254773528196e-08 + dVar4 + dVar3 * -1.5707963109016418;
  }
  else if ((uint)fVar1 < 0x7f800000) {
    iVar2 = ((uint)fVar1 >> 0x17) - 0x96;
    local_28.len = (ulong64)(double)(float)((int)fVar1 + iVar2 * -0x800000);
    iVar2 = rem_pio2_large((__const_f64 *)&local_28.len,&local_28,iVar2,1,0);
    if ((int)param_1 < 0) {
      *param_2 = -(double)local_28.ptr;
      iVar2 = -iVar2;
    }
    else {
      *param_2 = (double)local_28.ptr;
    }
  }
  else {
    *param_2 = (double)(param_1 - param_1);
    iVar2 = 0;
  }
  return iVar2;
}

