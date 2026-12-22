
/* WARNING: Removing unreachable block (ram,0x0026b8ec) */
/* WARNING: Removing unreachable block (ram,0x0026b784) */
/* WARNING: Removing unreachable block (ram,0x0026b89c) */
/* WARNING: Removing unreachable block (ram,0x0026b860) */

undefined8 *
__powitf2(undefined8 local_res7ef,undefined8 param_2,undefined8 param_3,undefined8 param_4,
         undefined8 param_5,ulonglong param_6)

{
  uint uVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  undefined8 local_res74f;
  undefined8 local_res757;
  undefined8 local_res76f;
  undefined8 local_res777;
  undefined8 local_res77f;
  undefined8 local_res787;
  undefined1 local_res78f [16];
  undefined8 local_res79f;
  undefined8 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  undefined8 local_res7cf;
  undefined8 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  undefined8 local_res7f7;
  
  local_res74f = 0x3fff000000000000;
  local_res757 = 0;
  if ((param_6 & 1) != 0) {
    local_res74f = param_2;
    local_res757 = param_3;
  }
  puVar3 = (undefined8 *)(param_6 + 1);
  if (2 < (uint)puVar3) {
    puVar3 = &local_res7bf;
    uVar2 = param_6;
    do {
      uVar1 = (int)uVar2 + (int)((uVar2 & 0xffffffff) >> 0x1f) >> 1;
      uVar2 = (ulonglong)(int)uVar1;
      local_res79f = param_2;
      local_res7a7 = param_3;
      local_res7af = param_2;
      local_res7b7 = param_3;
      _Qp_mul(puVar3,&local_res7af,&local_res79f);
      param_3 = local_res7c7;
      param_2 = local_res7bf;
      local_res7e7 = local_res757;
      local_res7df = local_res74f;
      local_res7cf = local_res7bf;
      local_res7d7 = local_res7c7;
      _Qp_mul(&local_res7ef,&local_res7df,&local_res7cf);
      if ((uVar1 & 1) != 0) {
        local_res74f = local_res7ef;
        local_res757 = local_res7f7;
      }
    } while (2 < uVar1 + 1);
  }
  if ((uint)param_6 < 0x80000000) {
    return puVar3;
  }
  local_res76f = local_res74f;
  local_res777 = local_res757;
  local_res787 = 0;
  local_res77f = 0x3fff000000000000;
  _Qp_div(local_res78f,&local_res77f,&local_res76f);
  return puVar3;
}

