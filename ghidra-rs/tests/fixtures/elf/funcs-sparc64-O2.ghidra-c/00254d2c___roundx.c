
/* WARNING: Removing unreachable block (ram,0x00254dc4) */
/* WARNING: Removing unreachable block (ram,0x00254eac) */
/* WARNING: Removing unreachable block (ram,0x00254fbc) */
/* WARNING: Removing unreachable block (ram,0x0025504c) */
/* WARNING: Removing unreachable block (ram,0x00254f74) */
/* WARNING: Removing unreachable block (ram,0x00255078) */
/* WARNING: Removing unreachable block (ram,0x00254d2c) */
/* WARNING: Removing unreachable block (ram,0x00254e34) */
/* WARNING: Removing unreachable block (ram,0x00254f38) */
/* WARNING: Removing unreachable block (ram,0x00255008) */
/* WARNING: Removing unreachable block (ram,0x00254ef0) */
/* WARNING: Removing unreachable block (ram,0x00254e74) */
/* WARNING: Removing unreachable block (ram,0x00254d48) */

undefined8 *
__roundx(double param_1,undefined8 param_2,undefined8 *param_3,undefined8 param_4,undefined8 param_5
        )

{
  undefined8 *puVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  double dVar4;
  undefined8 local_res5f7;
  undefined2 local_res5ff;
  undefined8 local_res607;
  undefined8 local_res60f;
  double local_res617;
  undefined8 local_res61f;
  undefined1 local_res627 [16];
  undefined1 *local_res637;
  undefined8 local_res63f;
  undefined8 local_res647;
  double local_res64f;
  undefined8 local_res657;
  undefined8 local_res65f;
  undefined8 local_res667;
  undefined8 local_res66f;
  undefined8 local_res677;
  undefined8 local_res67f;
  undefined8 local_res687;
  undefined1 local_res68f [16];
  undefined8 local_res69f;
  undefined8 local_res6a7;
  undefined8 local_res6af;
  undefined8 local_res6b7;
  undefined1 local_res6bf [16];
  undefined8 local_res6cf;
  undefined8 local_res6d7;
  double local_res6df;
  undefined8 local_res6e7;
  undefined8 local_res6ef;
  undefined8 local_res6f7;
  undefined8 local_res6ff;
  undefined8 local_res707;
  undefined8 local_res70f;
  undefined8 local_res717;
  undefined8 local_res71f;
  undefined8 local_res727;
  undefined8 local_res72f;
  undefined8 local_res737;
  undefined8 local_res73f;
  undefined8 local_res747;
  double local_res74f;
  undefined8 local_res757;
  undefined8 local_res75f;
  undefined8 local_res767;
  undefined8 local_res76f;
  undefined8 local_res777;
  undefined8 local_res77f;
  undefined8 local_res787;
  undefined8 local_res78f;
  undefined8 local_res797;
  undefined8 local_res79f;
  undefined8 local_res7a7;
  double local_res7af;
  undefined8 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  double local_res7cf [2];
  undefined8 local_res7df [3];
  undefined1 local_res7f7 [684];
  
  __extendxftf2(param_4,param_5);
  uVar2 = (ulonglong)param_1 >> 0x30 & 0x7fff;
  *(undefined8 *)((ulonglong)local_res7cf | 8) = param_2;
  local_res7cf[0] = param_1;
  if (uVar2 < 0x406f) {
    dVar4 = ABS(param_1);
    local_res79f = 0x406f000000000000;
    local_res7a7 = 0;
    local_res7af = dVar4;
    local_res7b7 = param_2;
    _Qp_add(&local_res7bf,&local_res7af,&local_res79f);
    if (uVar2 < 0x3ffe) {
      *(undefined8 *)((ulonglong)local_res7df | 8) = local_res7c7;
      local_res7df[0] = local_res7bf;
      local_res637 = local_res7f7;
      local_res607 = 0;
      local_res60f = 0;
      local_res617 = param_1;
      local_res61f = param_2;
      _Qp_mul(local_res627,&local_res617,&local_res607);
    }
    else {
      local_res737 = local_res7c7;
      local_res72f = local_res7bf;
      local_res71f = 0xc06f000000000000;
      local_res727 = 0;
      _Qp_add(&local_res73f,&local_res72f,&local_res71f);
      local_res767 = local_res747;
      local_res75f = local_res73f;
      uVar3 = param_2;
      local_res74f = dVar4;
      local_res757 = param_2;
      _Qp_sub(&local_res76f,&local_res75f,&local_res74f);
      local_res77f = 0x3ffe000000000000;
      local_res787 = 0;
      local_res797 = local_res777;
      local_res78f = local_res76f;
      puVar1 = &local_res78f;
      _Qp_fgt(puVar1,&local_res77f);
      if ((int)puVar1 == 0) {
        local_res6cf = local_res76f;
        local_res6d7 = local_res777;
        local_res6df = dVar4;
        local_res6e7 = param_2;
        _Qp_add(local_res777,uVar3,&local_res6ef,&local_res6df,&local_res6cf);
        local_res717 = local_res777;
        local_res70f = local_res76f;
        local_res6ff = 0xbffe000000000000;
        local_res707 = 0;
        puVar1 = &local_res70f;
        _Qp_cmp(puVar1,&local_res6ff);
        if ((int)puVar1 < 2) {
          local_res6b7 = local_res6f7;
          local_res6af = local_res6ef;
          local_res69f = 0x3fff000000000000;
          local_res6a7 = 0;
          _Qp_add(local_res6bf,&local_res6af,&local_res69f);
        }
      }
      else {
        local_res63f = local_res76f;
        local_res647 = local_res777;
        local_res64f = dVar4;
        local_res657 = param_2;
        _Qp_add(local_res777,uVar3,&local_res65f,&local_res64f,&local_res63f);
        local_res66f = 0xbfff000000000000;
        local_res677 = 0;
        local_res687 = local_res667;
        local_res67f = local_res65f;
        _Qp_add(local_res68f,&local_res67f,&local_res66f);
      }
    }
  }
  __trunctfxf2(&local_res5f7);
  *(undefined2 *)(param_3 + 1) = local_res5ff;
  *param_3 = local_res5f7;
  return param_3;
}

