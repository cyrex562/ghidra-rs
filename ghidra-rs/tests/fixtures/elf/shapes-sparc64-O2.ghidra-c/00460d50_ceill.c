
/* WARNING: Removing unreachable block (ram,0x00460e80) */
/* WARNING: Removing unreachable block (ram,0x00460ef8) */
/* WARNING: Removing unreachable block (ram,0x00460fd0) */
/* WARNING: Removing unreachable block (ram,0x00461058) */
/* WARNING: Removing unreachable block (ram,0x00460d50) */
/* WARNING: Removing unreachable block (ram,0x00461014) */
/* WARNING: Removing unreachable block (ram,0x00460f50) */
/* WARNING: Removing unreachable block (ram,0x00460ec4) */
/* WARNING: Removing unreachable block (ram,0x00460e38) */
/* WARNING: Removing unreachable block (ram,0x00460db4) */

undefined ** ceill(ulonglong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong *puVar1;
  undefined8 *puVar2;
  undefined **ppuVar3;
  ulonglong uVar4;
  longlong lVar5;
  undefined8 uVar6;
  undefined8 local_res63f;
  undefined8 local_res647;
  undefined8 local_res64f;
  undefined8 local_res657;
  undefined1 local_res65f [16];
  undefined8 local_res66f;
  undefined8 local_res677;
  ulonglong local_res67f;
  undefined8 local_res687;
  undefined8 local_res68f;
  undefined8 local_res697;
  undefined8 local_res69f;
  undefined8 local_res6a7;
  undefined8 local_res6af;
  undefined8 local_res6b7;
  undefined8 local_res6bf;
  undefined8 local_res6c7;
  ulonglong local_res6cf;
  undefined8 local_res6d7;
  undefined8 local_res6df;
  undefined8 local_res6e7;
  undefined8 local_res6ef;
  undefined8 local_res6f7;
  ulonglong local_res6ff;
  undefined8 local_res707;
  undefined8 local_res70f;
  undefined8 local_res717;
  undefined8 local_res71f;
  undefined8 local_res727;
  undefined8 local_res72f;
  undefined8 local_res737;
  undefined1 local_res73f [16];
  undefined8 local_res74f;
  undefined8 local_res757;
  undefined8 local_res75f;
  undefined8 local_res767;
  undefined1 local_res76f [16];
  ulonglong local_res77f;
  undefined8 local_res787;
  undefined1 local_res78f [16];
  undefined8 local_res79f;
  undefined8 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  ulonglong local_res7bf;
  undefined8 local_res7c7;
  ulonglong local_res7cf [2];
  undefined1 local_res7df [708];
  
  ppuVar3 = &_GLOBAL_OFFSET_TABLE_;
  *(undefined8 *)((ulonglong)local_res7cf | 8) = param_2;
  local_res7af = 0;
  local_res7b7 = 0;
  puVar1 = &local_res7bf;
  local_res7bf = param_1;
  local_res7c7 = param_2;
  local_res7cf[0] = param_1;
  _Qp_feq(puVar1,&local_res7af);
  if (((int)puVar1 != 0) || (uVar4 = param_1 >> 0x30 & 0x7fff, 0x406e < uVar4)) {
    return &_GLOBAL_OFFSET_TABLE_;
  }
  local_res6ef = 0x406f000000000000;
  local_res6f7 = 0;
  uVar6 = param_2;
  local_res6ff = param_1;
  local_res707 = param_2;
  _Qp_add(&local_res70f,&local_res6ff,&local_res6ef);
  local_res74f = 0xc06f000000000000;
  local_res757 = 0;
  local_res767 = local_res717;
  local_res75f = local_res70f;
  _Qp_add(local_res76f,&local_res75f,&local_res74f);
  local_res6bf = 0xc06f000000000000;
  local_res6c7 = 0;
  local_res6cf = param_1;
  local_res6d7 = param_2;
  _Qp_add(0,uVar6,&local_res6df,&local_res6cf,&local_res6bf);
  local_res71f = 0x406f000000000000;
  local_res727 = 0;
  local_res737 = local_res6e7;
  local_res72f = local_res6df;
  _Qp_add(local_res73f,&local_res72f,&local_res71f);
  local_res77f = param_1;
  local_res787 = param_2;
  _Qp_sub(&local_res79f,local_res78f,&local_res77f);
  if (0x3ffe < uVar4) {
    local_res66f = local_res79f;
    local_res677 = local_res7a7;
    local_res67f = param_1;
    local_res687 = param_2;
    _Qp_add(&local_res68f,&local_res67f,&local_res66f);
    local_res6b7 = local_res7a7;
    local_res6af = local_res79f;
    local_res69f = 0;
    local_res6a7 = 0;
    puVar2 = &local_res6af;
    _Qp_cmp(0,param_4,puVar2,&local_res69f);
    if ((int)puVar2 == 1) {
      ppuVar3 = (undefined **)&_LCPI197_3;
      local_res657 = local_res697;
      local_res64f = local_res68f;
      local_res63f = 0x3fff000000000000;
      local_res647 = 0;
      _Qp_add(local_res65f,&local_res64f,&local_res63f);
    }
    return ppuVar3;
  }
  *(undefined8 *)((ulonglong)local_res7df | 8) = local_res7a7;
  if (param_1 < 0x8000000000000000) {
    lVar5 = 0x10e8;
  }
  else {
    lVar5 = 0x10e0;
  }
  return *(undefined ***)((longlong)&_GLOBAL_OFFSET_TABLE_ + lVar5);
}

