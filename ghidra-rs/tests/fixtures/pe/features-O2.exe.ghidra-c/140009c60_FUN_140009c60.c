
uint FUN_140009c60(float param_1,double *param_2)

{
  float fVar1;
  uint uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double local_28;
  double local_20;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar3 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    uVar2 = (uint)dVar3;
    dVar5 = dVar3 * -1.5893254773528196e-08 + dVar3 * -1.5707963109016418 + dVar4;
    *param_2 = dVar5;
    if (-0.7853981852531433 <= dVar5) {
      if (dVar5 <= 0.7853981852531433) {
        return uVar2;
      }
      dVar3 = dVar3 + 1.0;
      uVar2 = uVar2 + 1;
    }
    else {
      dVar3 = dVar3 + -1.0;
      uVar2 = uVar2 - 1;
    }
    *param_2 = dVar3 * -1.5893254773528196e-08 + dVar4 + dVar3 * -1.5707963109016418;
  }
  else if ((uint)fVar1 < 0x7f800000) {
    uVar2 = ((uint)fVar1 >> 0x17) - 0x96;
    local_20 = (double)(float)((int)fVar1 + uVar2 * -0x800000);
    uVar2 = FUN_140009da0((longlong)&local_20,(undefined1 (*) [16])&local_28,(ulonglong)uVar2,1,0);
    if ((int)param_1 < 0) {
      *param_2 = -local_28;
      uVar2 = -uVar2;
    }
    else {
      *param_2 = local_28;
    }
  }
  else {
    *param_2 = (double)(param_1 - param_1);
    uVar2 = 0;
  }
  return uVar2;
}

