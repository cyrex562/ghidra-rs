
ulong main(ulong param_1,long param_2)

{
  ulong uVar1;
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
  undefined *puVar26;
  undefined8 uVar27;
  float fVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined1 auStack_c4 [32];
  undefined4 local_a4;
  undefined8 local_a0;
  undefined8 local_98;
  
  gp = &__global_pointer_;
  local_a0 = 0;
  local_98 = 0x300000004;
  local_a4 = 0x35;
  iVar2 = rect_area(&_d);
  rect_grow(&local_a0,param_1);
  iVar3 = rect_area(&local_a0);
  dVar30 = (double)catalog_total();
  if ((long)param_1 < 2) {
    puVar26 = &DAT_ram_01000580;
  }
  else {
    puVar26 = *(undefined **)(param_2 + 8);
  }
  iVar4 = catalog_find(puVar26);
  iVar5 = count_chars("mississippi",0x73);
  copy_upper(auStack_c4,"shapes");
  iVar6 = str_hash(auStack_c4);
  iVar7 = flags_bump(&local_a4);
  iVar8 = sum_all(4,1,2,3,param_1);
  iVar9 = find_pair(_L__const_main_pairs,5,0x19);
  iVar10 = goto_retry((long)((int)(param_1 << 2) + (int)(param_1 << 4)));
  iVar11 = (int)(param_1 * 0x55555556 >> 0x20);
  iVar18 = (int)param_1;
  iVar11 = dispatch((long)(iVar18 + (iVar11 - (iVar11 >> 0x1f)) * -3),6,7);
  if ((long)param_1 < -2) {
    uVar27 = 0;
  }
  else {
    iVar12 = 0;
    uVar27 = 0;
    do {
      uVar27 = list_push(uVar27,(long)(iVar12 * iVar12));
      iVar12 = iVar12 + 1;
    } while ((iVar18 + 2U & -(uint)(0 < (int)(iVar18 + 2U))) + 1 != iVar12);
  }
  iVar12 = nested_switch(param_1,1);
  iVar13 = flags_pack(1,5,param_1);
  iVar14 = float_to_int_clamped((double)iVar18 * 400.5);
  dVar31 = (double)poly((double)iVar18);
  fVar28 = (float)scale_f(0x3fc00000,param_1);
  dVar32 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar29 = (float)union_float_bits(0x3f800000);
  iVar15 = union_swap(0x11223344);
  iVar16 = point_dist2(param_1 & 0xffffffff | 0x200000000,(param_1 + 1 << 0x20) + 5);
  iVar17 = list_sum(uVar27);
  list_free(uVar27);
  iVar18 = fib((long)(iVar18 + 8));
  uVar27 = g_big;
  iVar19 = mul64(g_big,param_1);
  iVar20 = div64(uVar27,param_1);
  iVar21 = mod64(uVar27,1000);
  iVar22 = shifts((long)-(int)(param_1 << 6),0xffffffff80000000,param_1);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup(param_1);
  uVar1 = (ulong)(iVar2 + iVar3 + (int)dVar30 + iVar6 + iVar4 + iVar5 +
                  iVar9 + iVar7 + iVar8 + iVar10 + iVar13 + iVar12 + iVar11 + (int)fVar29 + iVar15 +
                  iVar14 + (int)(dVar31 + dVar32 + (double)fVar28) + iVar16 +
                  iVar18 + iVar17 + iVar22 + iVar23 + iVar24 + iVar20 + iVar19 + iVar21 +
                 iVar25 + g_counter);
  log_value("total",uVar1);
  return uVar1 & 0xff;
}

