
/* WARNING: Removing unreachable block (ram,0x004600cc) */
/* WARNING: Removing unreachable block (ram,0x00460144) */
/* WARNING: Removing unreachable block (ram,0x004601b8) */
/* WARNING: Removing unreachable block (ram,0x00460018) */
/* WARNING: Removing unreachable block (ram,0x00460178) */
/* WARNING: Removing unreachable block (ram,0x004600fc) */
/* WARNING: Removing unreachable block (ram,0x00460090) */
/* WARNING: Removing unreachable block (ram,0x00460058) */

void FUN_00460018(ulonglong local_res7ef,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5)

{
  undefined8 *puVar1;
  ulonglong in_o3;
  ulonglong in_o4;
  ulonglong in_o5;
  undefined8 *puVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong *plVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  bool bVar9;
  longlong local_res68f [2];
  ulonglong local_res69f;
  undefined8 *local_res6af [2];
  undefined8 local_res6bf;
  undefined8 local_res6c7;
  undefined8 local_res6cf;
  undefined8 local_res6d7;
  undefined8 *local_res6df;
  ulonglong local_res6e7;
  undefined8 local_res6ef;
  undefined8 local_res6f7;
  undefined8 *local_res6ff;
  ulonglong local_res707;
  undefined8 local_res70f;
  undefined8 local_res717;
  undefined8 local_res71f;
  undefined8 local_res727;
  undefined8 local_res72f;
  undefined8 local_res737;
  undefined8 local_res73f;
  undefined8 local_res747;
  undefined8 local_res74f;
  undefined8 local_res757;
  undefined8 *local_res75f;
  ulonglong local_res767;
  undefined8 local_res76f;
  undefined8 local_res777;
  undefined8 local_res77f;
  undefined8 local_res787;
  undefined8 local_res78f;
  undefined8 local_res797;
  undefined8 local_res79f;
  undefined8 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  ulonglong local_res7cf [2];
  undefined8 local_res7df;
  undefined8 local_res7e7;
  
  local_res6bf = param_4;
  local_res6c7 = param_5;
  local_res6cf = param_2;
  local_res6d7 = param_3;
  _Qp_add(&local_res6df,&local_res6cf,&local_res6bf);
  local_res707 = local_res6e7;
  local_res6ff = local_res6df;
  uVar7 = param_3;
  local_res6ef = param_2;
  local_res6f7 = param_3;
  _Qp_sub(&local_res70f,&local_res6ff,&local_res6ef);
  local_res767 = local_res6e7;
  local_res75f = local_res6df;
  local_res74f = local_res70f;
  local_res757 = local_res717;
  uVar8 = uVar7;
  _Qp_sub(&local_res76f,&local_res75f,&local_res74f);
  local_res77f = local_res76f;
  local_res787 = local_res777;
  local_res78f = param_2;
  local_res797 = param_3;
  _Qp_sub(&local_res79f,&local_res78f,&local_res77f);
  local_res71f = local_res70f;
  local_res727 = local_res717;
  local_res72f = param_4;
  local_res737 = param_5;
  _Qp_sub(local_res717,uVar7,&local_res73f,&local_res72f,&local_res71f);
  local_res7c7 = local_res747;
  local_res7bf = local_res73f;
  local_res7af = local_res79f;
  local_res7b7 = local_res7a7;
  _Qp_add(local_res7a7,uVar8,local_res7cf,&local_res7bf,&local_res7af);
  uVar3 = 0x10a0;
  puVar2 = &_LCPI191_0;
  local_res7df = 0;
  local_res7e7 = 0;
  local_res7ef = local_res7cf[0];
  puVar1 = &local_res7ef;
  _Qp_fne(puVar1,&local_res7df);
  uVar5 = in_o4;
  if ((int)puVar1 != 0) {
    local_res6af[0] = local_res6df;
    *(ulonglong *)((ulonglong)local_res6af | 8) = local_res6e7;
    uVar3 = *(ulonglong *)((ulonglong)local_res6af | 8);
    bVar9 = ((ushort)((ulonglong)local_res6df >> 0x30) & 0x7fff) + (int)in_o4 != 0;
    in_o3 = (ulonglong)bVar9;
    in_o5 = uVar3 & 1;
    puVar2 = local_res6df;
    uVar5 = (ulonglong)(in_o5 == 0);
    if ((in_o5 == 0) != bVar9) {
      local_res69f = local_res7cf[0];
      uVar5 = (local_res7cf[0] ^ (ulonglong)local_res6df) >> 0x3e & 2;
      lVar4 = (uVar3 - uVar5) + 1;
      plVar6 = (longlong *)((ulonglong)local_res68f | 8);
      *plVar6 = lVar4;
      uVar5 = (ulonglong)(uVar3 < uVar5);
      uVar3 = (ulonglong)(lVar4 == 0);
      local_res68f[0] = (longlong)local_res6df + (uVar3 - uVar5);
      FUN_004461d4(local_res68f[0],*plVar6,local_res68f[0],uVar3,in_o4,plVar6,uVar5,uVar3);
      return;
    }
  }
  FUN_004461d4(local_res6df,local_res6e7,puVar2,uVar3,in_o4,in_o3,uVar5,in_o5);
  return;
}

