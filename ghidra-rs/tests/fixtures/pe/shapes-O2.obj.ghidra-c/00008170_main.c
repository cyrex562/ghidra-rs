
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(uint param_1,longlong param_2)

{
  double dVar1;
  double dVar2;
  double dVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  undefined8 uVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  float fVar15;
  float fVar16;
  undefined1 local_118 [32];
  undefined4 local_f8;
  undefined4 uStack_f4;
  undefined4 uStack_f0;
  undefined4 uStack_ec;
  undefined4 local_e4;
  int local_e0;
  int local_dc;
  int local_d8;
  int local_d4;
  int local_d0;
  int local_cc;
  int local_c8;
  int local_c4;
  int local_c0;
  int local_bc;
  int local_b8;
  int local_b4;
  int local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  
  __main();
  local_f8 = 0x4cd7af0f;
  uStack_f4 = 0xc1e8e189;
  uStack_f0 = 0x49fffffc;
  uStack_ec = 0x8341c489;
  local_e4 = 0x35;
  local_e0 = rect_area(0x82f0);
  rect_grow(&local_f8,param_1);
  iVar4 = rect_area(&local_f8);
  dVar1 = (double)catalog_total();
  if ((int)param_1 < 2) {
    uVar11 = 0x8356;
  }
  else {
    uVar11 = *(undefined8 *)(param_2 + 8);
  }
  local_dc = catalog_find(uVar11);
  local_d8 = count_chars(0x8369,0x73);
  copy_upper(local_118,0x8386);
  local_d4 = str_hash(local_118);
  local_d0 = flags_bump(&local_e4);
  iVar5 = sum_all(4,1,2,3,param_1);
  local_cc = find_pair(0x83ae,5,0x19);
  local_c8 = goto_retry(param_1 * 0x14);
  local_c4 = dispatch((int)param_1 % 3,6,7);
  iVar14 = 0;
  if ((int)param_1 < -2) {
    uVar11 = 0;
  }
  else {
    iVar12 = param_1 + 2;
    if (iVar12 < 1) {
      iVar12 = 0;
    }
    uVar11 = 0;
    do {
      uVar11 = list_push(uVar11,iVar14 * iVar14);
      iVar14 = iVar14 + 1;
    } while (iVar12 + 1 != iVar14);
  }
  local_c0 = nested_switch(param_1,1);
  local_b8 = flags_pack(1,5,param_1);
  local_bc = float_to_int_clamped(SUB84((double)(int)param_1 * -NAN,0));
  dVar2 = (double)poly(SUB84((double)(int)param_1,0));
  fVar15 = (float)scale_f(0xe8da8948,param_1);
  dVar3 = (double)lerp(0x3e8bae5,0xe1c1f989eb0144c3,0xfffffc94e8f88941);
  fVar16 = (float)union_float_bits(0x3f800000);
  local_b4 = union_swap(0x11223344);
  local_ac = point_dist2((ulonglong)param_1 | 0x200000000,(ulonglong)(param_1 + 1) << 0x20 | 5);
  local_a8 = (int)fVar16;
  local_9c = (int)dVar1;
  local_b0 = (int)((double)fVar15 + dVar3 + dVar2);
  local_a4 = list_sum(uVar11);
  list_free(uVar11);
  local_a0 = fib(param_1 + 8);
  uVar11 = g_big;
  iVar14 = mul64(g_big,(longlong)(int)param_1);
  iVar12 = div64(uVar11,(longlong)(int)param_1);
  iVar6 = mod64(uVar11,1000);
  iVar7 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar8 = next_id();
  iVar9 = next_id();
  iVar10 = table_lookup(param_1);
  uVar13 = iVar5 + local_cc + local_c8 + local_c4 + local_c0 + local_b8 +
           iVar4 + local_e0 + local_dc + local_d8 + local_d4 + local_d0 + local_9c + local_a8 +
           local_b4 + local_ac + local_bc + local_a4 + local_a0 + iVar7 + iVar8 +
           iVar6 + iVar12 + iVar14 + iVar9 + local_b0 + iVar10 + _g_counter;
  log_value(&DAT_00008633,uVar13);
  return uVar13 & 0xff;
}

