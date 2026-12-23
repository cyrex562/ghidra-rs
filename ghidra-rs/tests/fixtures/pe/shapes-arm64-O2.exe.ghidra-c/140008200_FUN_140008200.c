
uint FUN_140008200(float param_1,double *param_2)

{
  float fVar1;
  int iVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_30;
  double local_28;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar6 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
    uVar3 = (uint)dVar5;
    *param_2 = dVar6;
    if (-0.7853981852531433 <= dVar6) {
      if (dVar6 <= 0.7853981852531433) {
        return uVar3;
      }
      dVar6 = 1.0;
      uVar3 = uVar3 + 1;
    }
    else {
      dVar6 = -1.0;
      uVar3 = uVar3 - 1;
    }
    *param_2 = dVar4 + (dVar5 + dVar6) * -1.5707963109016418 +
               (dVar5 + dVar6) * -1.5893254773528196e-08;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    iVar2 = ((uint)fVar1 >> 0x17) - 0x96;
    local_30 = (double)(float)((int)fVar1 + iVar2 * -0x800000);
    uVar3 = FUN_140008340(&local_30,&local_28,iVar2,1,0);
    if ((int)param_1 < 0) {
      local_28 = -local_28;
      uVar3 = -uVar3;
    }
    *param_2 = local_28;
  }
  else {
    uVar3 = 0;
    *param_2 = (double)(param_1 - param_1);
  }
  return uVar3;
}

