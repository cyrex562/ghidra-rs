
/* WARNING: Removing unreachable block (ram,0x00444164) */
/* WARNING: Removing unreachable block (ram,0x004440f0) */
/* WARNING: Removing unreachable block (ram,0x00444138) */
/* WARNING: Removing unreachable block (ram,0x00443fb0) */
/* WARNING: Removing unreachable block (ram,0x0044411c) */
/* WARNING: Removing unreachable block (ram,0x004440a4) */
/* WARNING: Removing unreachable block (ram,0x00444048) */
/* WARNING: Removing unreachable block (ram,0x00443ffc) */

undefined8 * tanl(double param_1,undefined8 param_2)

{
  uint uVar1;
  double *pdVar2;
  undefined8 *puVar3;
  double local_res707;
  undefined8 local_res70f;
  double local_res717;
  undefined8 local_res71f;
  undefined1 local_res727 [16];
  undefined8 local_res737;
  undefined8 local_res73f;
  double local_res747;
  undefined8 local_res74f;
  undefined1 local_res757 [8];
  undefined8 local_res75f;
  undefined8 local_res767;
  undefined8 local_res76f;
  double local_res777;
  undefined8 local_res77f;
  undefined1 local_res787 [8];
  undefined8 local_res78f;
  undefined8 local_res79f;
  undefined8 local_res7a7;
  double local_res7af;
  undefined8 local_res7b7;
  double local_res7bf;
  undefined8 local_res7cf [2];
  undefined8 local_res7df;
  undefined8 local_res7e7;
  undefined8 local_res7f7 [85];
  
  puVar3 = (undefined8 *)((ulonglong)param_1 >> 0x30 & 0x7fff);
  uVar1 = (uint)puVar3;
  local_res7bf = param_1;
  if (uVar1 == 0x7fff) {
    local_res707 = param_1;
    local_res70f = param_2;
    local_res717 = param_1;
    local_res71f = param_2;
    _Qp_sub(local_res727,&local_res717,&local_res707);
    return puVar3;
  }
  local_res7af = ABS(param_1);
  local_res79f = 0x3ffe921fb54442d1;
  local_res7a7 = 0x8469898cc51701b8;
  pdVar2 = &local_res7af;
  local_res7b7 = param_2;
  _Qp_cmp(pdVar2,&local_res79f);
  if ((int)pdVar2 != 1) {
    FUN_00444614(param_1,param_2);
    FUN_00446894(local_res7cf[0],*(undefined8 *)((ulonglong)local_res7cf | 8),local_res7df,
                 local_res7e7);
    return (undefined8 *)((ulonglong)local_res7cf | 8);
  }
  if (0x3fc6 < uVar1) {
    FUN_00446894(param_1,param_2,0,0);
    return &_LCPI109_1;
  }
  local_res767 = 0x3f87000000000000;
  local_res76f = 0;
  local_res777 = param_1;
  local_res77f = param_2;
  _Qp_mul(local_res787,&local_res777,&local_res767);
  local_res737 = 0x4077000000000000;
  local_res73f = 0;
  local_res747 = param_1;
  local_res74f = param_2;
  _Qp_add(local_res757,&local_res747,&local_res737);
  if (uVar1 == 0) {
    local_res75f = local_res78f;
  }
  *(undefined8 *)((ulonglong)local_res7cf | 8) = local_res75f;
  return local_res7f7;
}

