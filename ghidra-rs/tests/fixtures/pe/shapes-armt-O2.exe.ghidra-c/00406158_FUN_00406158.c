
uint FUN_00406158(float param_1,double *param_2)

{
  float fVar1;
  uint uVar2;
  int iVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double local_20;
  double local_18;
  
  fVar1 = ABS(param_1);
  if ((uint)fVar1 < 0x4dc90fdb) {
    dVar4 = (double)param_1;
    dVar5 = dVar4 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    uVar2 = (uint)(longlong)dVar5;
    dVar6 = dVar4 + dVar5 * -1.5707963109016418 + dVar5 * -1.5893254773528196e-08;
    *param_2 = dVar6;
    if (-0.7853981852531433 <= dVar6) {
      if (dVar6 <= 0.7853981852531433) {
        return uVar2;
      }
      dVar6 = 1.0;
      uVar2 = uVar2 + 1;
    }
    else {
      dVar6 = -1.0;
      uVar2 = uVar2 - 1;
    }
    *param_2 = dVar4 + (dVar5 + dVar6) * -1.5707963109016418 +
               (dVar5 + dVar6) * -1.5893254773528196e-08;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    iVar3 = ((uint)fVar1 >> 0x17) - 0x96;
    local_20 = (double)(float)((int)fVar1 + iVar3 * -0x800000);
    uVar2 = FUN_00406280(&local_20,&local_18,iVar3,1,0);
    if (0x7fffffff < (uint)param_1) {
      local_18 = -local_18;
      uVar2 = -uVar2;
    }
    *param_2 = local_18;
  }
  else {
    uVar2 = 0;
    *param_2 = (double)(param_1 - param_1);
  }
  return uVar2;
}

