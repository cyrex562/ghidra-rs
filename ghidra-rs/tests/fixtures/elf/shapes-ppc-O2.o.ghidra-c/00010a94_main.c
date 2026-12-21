
uint main(uint param_1,int param_2)

{
  ulonglong uVar1;
  undefined *puVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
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
  uint uVar19;
  int iVar20;
  int iVar21;
  double in_f1;
  double dVar22;
  double dVar23;
  double dVar24;
  double dVar25;
  uint local_108 [4];
  int local_f8;
  int local_f4;
  int local_f0;
  int local_ec;
  int local_e8;
  int local_e4;
  int local_e0;
  int local_dc;
  undefined4 local_d8;
  uint uStack_d4;
  longlong local_d0;
  longlong local_c8;
  longlong local_c0;
  undefined1 auStack_b4 [32];
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  undefined4 local_80;
  int local_7c;
  uint local_78;
  undefined4 local_74;
  
  local_80 = 5;
  local_84 = 3;
  local_88 = 4;
  local_8c = 0;
  local_90 = 0;
  local_94 = 0xa0030000;
  local_108[3] = param_1 + 1;
  local_74 = 2;
  local_108[1] = 2;
  local_108[2] = 5;
  local_108[0] = param_1;
  local_7c = local_108[3];
  local_78 = param_1;
  local_dc = point_dist2(local_108,local_108 + 2);
  local_e0 = rect_area(&DAT_00011078);
  rect_grow(&local_90,param_1);
  local_e4 = rect_area(&local_90);
  catalog_total();
  puVar2 = &DAT_00011024;
  if (1 < (int)param_1) {
    puVar2 = *(undefined **)(param_2 + 4);
  }
  local_e8 = catalog_find(puVar2);
  local_ec = count_chars(&DAT_0001105c,0x73);
  copy_upper(auStack_b4,s_shapes_00011048);
  local_f0 = str_hash(auStack_b4);
  local_f4 = flags_bump(&local_94);
  local_f8 = sum_all(4,1,2,3,param_1);
  iVar3 = find_pair(&DAT_00011088,5,0x19);
  iVar4 = goto_retry(param_1 * 0x14);
  uVar1 = (longlong)(int)param_1 / 3 + ((longlong)(int)param_1 >> 0x3f);
  iVar5 = dispatch(param_1 + ((int)uVar1 + (int)((uVar1 & 0xffffffff) >> 0x1f)) * -3,6,7);
  uVar6 = 0;
  if (-3 < (int)param_1) {
    iVar21 = (param_1 + 2 & ~((int)(param_1 + 2) >> 0x1f)) + 1;
    iVar20 = 0;
    do {
      uVar6 = list_push(uVar6,iVar20 * iVar20);
      iVar21 = iVar21 + -1;
      iVar20 = iVar20 + 1;
    } while (iVar21 != 0);
  }
  iVar7 = nested_switch(param_1,1);
  iVar8 = flags_pack(1,5,param_1);
  local_d8 = 0x43300000;
  uStack_d4 = param_1 ^ 0x80000000;
  dVar25 = (double)CONCAT44(0x43300000,uStack_d4) - 4503601774854144.0;
  iVar9 = float_to_int_clamped();
  poly();
  dVar22 = 1.5;
  scale_f(param_1);
  dVar23 = 1.0;
  lerp();
  dVar24 = dVar23;
  union_float_bits(0x3f800000);
  iVar10 = union_swap(0x11223344);
  local_c0 = (longlong)(int)dVar23;
  local_d0 = (longlong)(int)in_f1;
  iVar20 = (int)(dVar25 + dVar24 + dVar22);
  local_c8 = (longlong)iVar20;
  iVar11 = list_sum(uVar6);
  list_free(uVar6);
  iVar12 = fib(param_1 + 8);
  iVar21 = DAT_00010fd4;
  uVar6 = g_big;
  iVar17 = DAT_00010fd4;
  mul64(g_big,DAT_00010fd4,(int)param_1 >> 0x1f,param_1);
  iVar18 = iVar21;
  div64(uVar6,iVar21,(int)param_1 >> 0x1f,param_1);
  mod64(uVar6,iVar21,0,1000);
  iVar13 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar14 = next_id();
  iVar15 = next_id();
  iVar16 = table_lookup(param_1);
  uVar19 = local_e0 + local_dc + local_e4 + (int)in_f1 + local_e8 + local_ec + local_f0 + local_f4 +
           local_f8 + iVar3 + iVar4 + iVar5 + iVar7 + iVar8 + iVar9 + (int)dVar23 + iVar10 + iVar20
           + iVar11 + iVar12 + iVar13 + iVar14 + iVar18 + iVar17 + iVar21 + iVar15 + iVar16 +
           g_counter;
  log_value(s_total_00011035,uVar19);
  return uVar19 & 0xff;
}

