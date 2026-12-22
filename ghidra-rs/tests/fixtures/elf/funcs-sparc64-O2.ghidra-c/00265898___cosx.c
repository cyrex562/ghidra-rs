
/* WARNING: Removing unreachable block (ram,0x00265a4c) */
/* WARNING: Removing unreachable block (ram,0x00265940) */
/* WARNING: Removing unreachable block (ram,0x00265af4) */
/* WARNING: Removing unreachable block (ram,0x00265990) */
/* WARNING: Removing unreachable block (ram,0x00265898) */
/* WARNING: Removing unreachable block (ram,0x00265a9c) */
/* WARNING: Removing unreachable block (ram,0x00265a2c) */
/* WARNING: Removing unreachable block (ram,0x002659d4) */
/* WARNING: Removing unreachable block (ram,0x00265924) */
/* WARNING: Removing unreachable block (ram,0x002658d8) */

undefined8 *
__cosx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,ulonglong param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  undefined8 local_res77f;
  undefined2 local_res787;
  undefined8 local_res78f;
  undefined2 local_res797;
  undefined8 local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined2 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  undefined8 local_res7cf [2];
  undefined8 local_res7df;
  undefined8 local_res7e7;
  ushort local_res7f7;
  
  uVar1 = (uint)(param_4 & 0x7fff);
  local_res7a7 = (undefined2)param_4;
  local_res79f = param_3;
  if (uVar1 == 0x7fff) {
    __subxf3(&local_res77f,param_3,param_4);
    *(undefined2 *)(param_2 + 1) = local_res787;
    *param_2 = local_res77f;
    return param_2;
  }
  __lexf2(param_3,param_4 & 0x7fff);
  if (0x7fffffff < (uint)param_3) {
    if (uVar1 < 0x3fbf) {
      __addxf3(&local_res78f,0x8000000000000000,0x3fff);
      *(undefined2 *)(param_2 + 1) = local_res797;
      *param_2 = local_res78f;
      return param_2;
    }
    FUN_0024deb0(&local_res7af,&local_res79f,&_L__anon_973084257);
    *(undefined2 *)(param_2 + 1) = local_res7b7;
    *param_2 = local_res7af;
    return param_2;
  }
  puVar2 = &local_res79f;
  FUN_0024572c(puVar2,&local_res7af);
  uVar1 = (uint)puVar2 & 3;
  if (uVar1 < 2) {
    if (((ulonglong)puVar2 & 3) != 0) {
      local_res7cf[0] = local_res7af;
      local_res7df = local_res7bf;
      local_res7e7 = local_res7c7;
      FUN_0024e900(&local_res7ef,local_res7cf,&local_res7df,1);
LAB_00265aa4:
      *(ushort *)(param_2 + 1) = local_res7f7 ^ 0x8000;
      *param_2 = local_res7ef;
      return param_2;
    }
    local_res7cf[0] = local_res7af;
    local_res7df = local_res7bf;
    local_res7e7 = local_res7c7;
    FUN_0024deb0(&local_res7ef,local_res7cf,&local_res7df);
  }
  else {
    if (uVar1 == 2) {
      local_res7cf[0] = local_res7af;
      local_res7df = local_res7bf;
      local_res7e7 = local_res7c7;
      FUN_0024deb0(&local_res7ef,local_res7cf,&local_res7df);
      goto LAB_00265aa4;
    }
    local_res7cf[0] = local_res7af;
    local_res7df = local_res7bf;
    local_res7e7 = local_res7c7;
    FUN_0024e900(&local_res7ef,local_res7cf,&local_res7df,1);
  }
  *(ushort *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

