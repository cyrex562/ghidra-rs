
uint main(ulong param_1,long param_2)

{
  int iVar1;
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
  undefined *puVar24;
  uint uVar25;
  int iVar26;
  undefined8 uVar27;
  float fVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined1 auStack_b4 [32];
  undefined4 local_94;
  undefined8 local_90;
  undefined8 local_88;
  
  local_88 = 0x300000004;
  local_90 = 0;
  local_94 = 0x35;
  iVar2 = rect_area();
  rect_grow(&local_90,param_1);
  iVar3 = rect_area(&local_90);
  dVar30 = (double)catalog_total();
  if ((long)param_1 < 2) {
    puVar24 = &DAT_001012ac;
  }
  else {
    puVar24 = *(undefined **)(param_2 + 8);
  }
  iVar4 = catalog_find(puVar24);
  iVar5 = count_chars("mississippi",0x73);
  copy_upper(auStack_b4,"shapes");
  iVar6 = str_hash(auStack_b4);
  iVar7 = flags_bump(&local_94);
  iVar23 = (int)param_1;
  iVar8 = sum_all(4,1,2,3,iVar23);
  iVar9 = find_pair(&DAT_00101230,5,0x19);
  iVar10 = goto_retry(iVar23 * 0x14);
  iVar11 = dispatch(iVar23 % 3,6,7);
  uVar27 = 0;
  if (-3 < (long)param_1) {
    iVar1 = iVar23 + 2;
    iVar26 = 0;
    if (iVar1 < 1) {
      iVar1 = 0;
    }
    uVar27 = 0;
    do {
      uVar27 = list_push(uVar27,iVar26 * iVar26);
      iVar26 = iVar26 + 1;
    } while (iVar1 + 1 != iVar26);
  }
  iVar1 = nested_switch(iVar23,1);
  iVar26 = flags_pack(1,5,iVar23);
  iVar12 = float_to_int_clamped((double)iVar23 * 400.5);
  dVar31 = (double)poly((double)iVar23);
  fVar28 = (float)scale_f(0x3fc00000,iVar23);
  dVar32 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar29 = (float)union_float_bits(0x3f800000);
  iVar13 = union_swap(0x11223344);
  iVar14 = point_dist2(param_1 & 0xffffffff | 0x200000000,(long)(iVar23 + 1) << 0x20 | 5);
  iVar15 = list_sum(uVar27);
  list_free(uVar27);
  iVar16 = fib(iVar23 + 8);
  uVar27 = g_big;
  iVar17 = mul64(g_big,iVar23);
  iVar18 = div64(uVar27,iVar23);
  iVar19 = mod64(uVar27,1000);
  iVar20 = shifts(iVar23 * -0x40,0xffffffff80000000,iVar23);
  iVar21 = next_id();
  iVar22 = next_id();
  iVar23 = table_lookup(iVar23);
  uVar25 = iVar3 + iVar2 + (int)dVar30 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 +
           iVar11 + iVar1 + iVar26 + iVar12 + (int)fVar29 + iVar13 + iVar14 +
           (int)(dVar31 + dVar32 + (double)fVar28) + iVar15 + iVar16 + iVar20 + iVar21 +
           iVar18 + iVar17 + iVar19 + iVar22 + iVar23 + g_counter;
  log_value("total",uVar25);
  return uVar25 & 0xff;
}

