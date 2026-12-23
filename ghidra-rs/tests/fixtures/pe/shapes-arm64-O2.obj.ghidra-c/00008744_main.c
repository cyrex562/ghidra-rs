
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(uint param_1,longlong param_2)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  undefined8 uVar26;
  float fVar27;
  float fVar28;
  double dVar29;
  double dVar30;
  double dVar31;
  undefined1 auStack_c0 [32];
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined4 local_4;
  
  local_4 = 0x35;
  uStack_98 = uRam0000000000058058;
  local_a0 = _DAT_00058050;
  iVar2 = rect_area();
  rect_grow(&local_a0,param_1);
  iVar3 = rect_area(&local_a0);
  dVar29 = (double)catalog_total();
  if ((int)param_1 < 2) {
    uVar26 = 0x7c074;
  }
  else {
    uVar26 = *(undefined8 *)(param_2 + 8);
  }
  iVar4 = catalog_find(uVar26);
  iVar5 = count_chars(0x80078,0x73);
  copy_upper(auStack_c0,0x8c084);
  iVar6 = str_hash(auStack_c0);
  iVar7 = flags_bump(&local_4);
  iVar8 = sum_all(4,1,2,3,param_1);
  iVar9 = find_pair(0x68060,5,0x19);
  iVar10 = goto_retry(param_1 * 0x14);
  iVar11 = dispatch((int)param_1 % 3,6,7);
  if ((int)param_1 < -2) {
    uVar26 = 0;
  }
  else {
    iVar12 = 0;
    uVar26 = 0;
    do {
      uVar26 = list_push(uVar26,iVar12 * iVar12);
      iVar12 = iVar12 + 1;
    } while ((param_1 + 2 & ((int)(param_1 + 2) >> 0x1f ^ 0xffffffffU)) + 1 != iVar12);
  }
  iVar12 = nested_switch(param_1,1);
  iVar13 = flags_pack(1,5,param_1);
  iVar14 = float_to_int_clamped((double)(int)param_1 * 400.5);
  dVar30 = (double)poly((double)(int)param_1);
  fVar27 = (float)scale_f(0x3fc00000,param_1);
  dVar31 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar28 = (float)union_float_bits(0x3f800000);
  iVar15 = union_swap(0x11223344);
  iVar16 = point_dist2((ulonglong)param_1 | 0x200000000,(ulonglong)(param_1 + 1) << 0x20 | 5);
  iVar17 = list_sum(uVar26);
  list_free(uVar26);
  iVar18 = fib(param_1 + 8);
  uVar26 = g_big;
  iVar19 = mul64(g_big,(longlong)(int)param_1);
  iVar20 = div64(uVar26,(longlong)(int)param_1);
  iVar21 = mod64(uVar26,1000);
  iVar22 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup(param_1);
  uVar1 = iVar3 + iVar2 + iVar4 + iVar5 + iVar6 + (int)dVar29 +
          iVar7 + iVar8 + iVar9 + iVar10 + iVar11 + iVar12 + iVar13 + (int)fVar28 + iVar15 + iVar14
          + iVar16 + iVar17 + iVar18 + iVar22 + iVar23 + iVar20 + iVar19 + iVar21 + iVar24 + iVar25
          + g_counter + (int)(dVar30 + dVar31 + (double)fVar27);
  log_value(0x9308b,uVar1);
  return uVar1 & 0xff;
}

