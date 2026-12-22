
/* WARNING: Removing unreachable block (ram,0x00443dbc) */
/* WARNING: Removing unreachable block (ram,0x00443e68) */
/* WARNING: Removing unreachable block (ram,0x00443d38) */
/* WARNING: Removing unreachable block (ram,0x00443e10) */
/* WARNING: Removing unreachable block (ram,0x00443d54) */

undefined8 *
__truncx(ulonglong param_1,ulonglong param_2,undefined8 *param_3,undefined8 param_4,
        undefined8 param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined8 local_res76f;
  undefined2 local_res777;
  undefined8 local_res77f;
  undefined8 local_res787;
  ulonglong local_res78f;
  ulonglong local_res797;
  undefined8 local_res79f;
  undefined8 local_res7a7;
  ulonglong local_res7af [3];
  undefined1 *local_res7c7;
  ulonglong local_res7cf [2];
  undefined8 local_res7df [3];
  undefined1 local_res7f7 [684];
  
  __extendxftf2(param_4,param_5);
  uVar3 = param_1 >> 0x30 & 0xffffffff00007fff;
  uVar4 = (uint)uVar3;
  *(ulonglong *)((ulonglong)local_res7cf | 8) = param_2;
  local_res7cf[0] = param_1;
  if (uVar4 < 0x406f) {
    uVar5 = *(ulonglong *)((ulonglong)local_res7cf | 8);
    uVar3 = uVar3 + 0xffffc011;
    if (uVar4 < 0x3fff) {
      uVar3 = 1;
    }
    uVar1 = 0xffffffffffffffff;
    uVar2 = 0xffffffffffffffff;
    __lshrti3(0xffffffffffffffff,0xffffffffffffffff,uVar3 & 0xffffffff);
    if ((uVar2 & uVar5) != 0 || (uVar1 & param_1) != 0) {
      local_res77f = 0x4077000000000000;
      local_res787 = 0;
      local_res78f = param_1;
      local_res797 = param_2;
      _Qp_add(&local_res79f,&local_res78f,&local_res77f);
      *(undefined8 *)((ulonglong)local_res7df | 8) = local_res7a7;
      local_res7df[0] = local_res79f;
      local_res7c7 = local_res7f7;
      *(ulonglong *)((ulonglong)local_res7af | 8) = uVar5 & ~uVar2;
      local_res7af[0] = param_1 & ~uVar1;
    }
  }
  __trunctfxf2(&local_res76f);
  *(undefined2 *)(param_3 + 1) = local_res777;
  *param_3 = local_res76f;
  return param_3;
}

