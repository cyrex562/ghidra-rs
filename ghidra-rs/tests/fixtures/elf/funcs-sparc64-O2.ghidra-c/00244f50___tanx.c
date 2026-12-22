
/* WARNING: Removing unreachable block (ram,0x00244ff4) */
/* WARNING: Removing unreachable block (ram,0x002450e0) */
/* WARNING: Removing unreachable block (ram,0x002450a0) */
/* WARNING: Removing unreachable block (ram,0x00244f50) */
/* WARNING: Removing unreachable block (ram,0x00245138) */
/* WARNING: Removing unreachable block (ram,0x00245028) */
/* WARNING: Removing unreachable block (ram,0x00244fdc) */
/* WARNING: Removing unreachable block (ram,0x00244f90) */

undefined8 *
__tanx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,ulonglong param_4)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined2 uVar4;
  undefined8 local_res767;
  undefined2 local_res76f;
  undefined1 local_res77f [16];
  undefined1 local_res78f [16];
  undefined8 local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  undefined8 local_res7cf;
  undefined8 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  undefined2 local_res7f7;
  
  uVar1 = (uint)(param_4 & 0x7fff);
  uVar4 = (undefined2)param_4;
  local_res79f = param_3;
  local_res7a7 = uVar4;
  if (uVar1 == 0x7fff) {
    __subxf3(&local_res767,param_3,param_4);
    *(undefined2 *)(param_2 + 1) = local_res76f;
    *param_2 = local_res767;
    return param_2;
  }
  uVar2 = param_3;
  __lexf2(param_3,param_4 & 0x7fff);
  if ((uint)uVar2 < 0x80000000) {
    puVar3 = &local_res79f;
    FUN_0024572c(puVar3,&local_res7af);
    local_res7cf = local_res7af;
    local_res7d7 = local_res7b7;
    local_res7df = local_res7bf;
    local_res7e7 = local_res7c7;
    FUN_00247a98(&local_res7ef,&local_res7cf,&local_res7df,(ulonglong)puVar3 & 1);
    *(undefined2 *)(param_2 + 1) = local_res7f7;
    *param_2 = local_res7ef;
    return param_2;
  }
  if (0x3fde < uVar1) {
    FUN_00247a98(&local_res7af,&local_res79f,&_L__anon_973084257,0);
    *(undefined2 *)(param_2 + 1) = local_res7b7._0_2_;
    *param_2 = local_res7af;
    return param_2;
  }
  if (uVar1 == 0) {
    __mulxf3(local_res77f,param_3,param_4);
  }
  else {
    __addxf3(local_res78f,param_3,param_4);
  }
  *(undefined2 *)(param_2 + 1) = uVar4;
  *param_2 = param_3;
  return param_2;
}

