
uint main(int param_1,int param_2)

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
  int iVar24;
  uint uVar25;
  int in_GS_OFFSET;
  longdouble lVar26;
  longdouble lVar27;
  longdouble lVar28;
  longdouble lVar29;
  longdouble lVar30;
  undefined *local_b8;
  int local_7c;
  undefined4 local_78;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined1 local_48 [20];
  undefined1 local_34 [32];
  int local_14;
  
  local_14 = *(int *)(in_GS_OFFSET + 0x14);
  local_58 = 0;
  local_54 = 0;
  local_50 = 4;
  local_4c = 3;
  local_5c = 0x35;
  memcpy(local_48,&DAT_000104a8,0x14);
  iVar1 = point_dist2(param_1,2,5,param_1 + 1);
  iVar2 = rect_area(&local_58);
  rect_grow(&local_58,param_1);
  iVar3 = rect_area(&local_58);
  iVar4 = union_swap(0x11223344);
  lVar26 = (longdouble)union_float_bits(0x3f800000);
  lVar27 = (longdouble)catalog_total();
  if (param_1 < 2) {
    local_b8 = &DAT_000104df;
  }
  else {
    local_b8 = *(undefined **)(param_2 + 4);
  }
  iVar5 = catalog_find(local_b8);
  iVar6 = count_chars("mississippi",0x73);
  copy_upper(local_34,"shapes");
  iVar7 = str_hash(local_34);
  lVar28 = (longdouble)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  lVar29 = (longdouble)scale_f(0x3fc00000,param_1);
  lVar30 = (longdouble)poly((double)param_1);
  iVar8 = float_to_int_clamped((double)param_1 * 400.5);
  iVar9 = flags_pack(1,5,param_1);
  iVar10 = flags_bump(&local_5c);
  iVar11 = sum_all(4,1,2,3,param_1);
  iVar12 = find_pair(local_48,5,0x19);
  iVar13 = nested_switch(param_1,1);
  iVar14 = goto_retry(param_1 * 0x14);
  iVar15 = dispatch(param_1 % 3,6,7);
  local_78 = 0;
  for (local_7c = 0; local_7c < param_1 + 3; local_7c = local_7c + 1) {
    local_78 = list_push(local_78);
  }
  iVar16 = list_sum(local_78);
  list_free(local_78);
  iVar17 = fib(param_1 + 8);
  iVar18 = mul64(g_big,DAT_00014ff4,param_1,param_1 >> 0x1f);
  iVar19 = div64(g_big,DAT_00014ff4,param_1,param_1 >> 0x1f);
  iVar20 = mod64(g_big,DAT_00014ff4,1000,0);
  iVar21 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar22 = next_id();
  iVar23 = next_id();
  iVar24 = table_lookup(param_1);
  uVar25 = iVar15 + iVar12 + iVar13 + iVar14 +
                    iVar11 + iVar9 + iVar10 +
                             iVar8 + (int)((float)lVar28 + (float)lVar29 + (float)lVar30) +
                                     iVar7 + iVar6 + (int)lVar27 + iVar5 +
                                                     iVar4 + (int)lVar26 + iVar3 + iVar1 + iVar2 +
           iVar16 + iVar17 + iVar18 + iVar19 + iVar20 + iVar21 +
           iVar22 + iVar23 + iVar24 + g_counter;
  log_value("total",uVar25);
  if (*(int *)(in_GS_OFFSET + 0x14) != local_14) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar25 & 0xff;
}

