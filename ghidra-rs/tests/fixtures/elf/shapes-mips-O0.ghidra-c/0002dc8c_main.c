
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
  undefined8 in_f0_1;
  double dVar26;
  double dVar27;
  double dVar28;
  undefined4 uVar29;
  undefined4 *local_90;
  int local_7c;
  undefined4 local_78;
  u8 auStack_54 [4];
  u8 auStack_50 [16];
  u8 auStack_40 [20];
  undefined1 auStack_2c [32];
  usize local_c;
  
  local_c = __stack_chk_guard;
  memcpyFast(auStack_50,___const_main_r,0x10);
  memcpyFast(auStack_54,(____const_u8)&___const_main_f,4);
  memcpyFast(auStack_40,&DAT_00010a90,0x14);
  iVar1 = point_dist2(param_1,2,5,param_1 + 1);
  iVar2 = rect_area(auStack_50);
  rect_grow(auStack_50,param_1);
  iVar3 = rect_area(auStack_50);
  iVar4 = union_swap(0x11223344);
  union_float_bits(0x3f800000);
  dVar26 = (double)CONCAT44((int)((ulonglong)in_f0_1 >> 0x20),(int)(float)in_f0_1);
  catalog_total();
  if (param_1 < 2) {
    local_90 = &__str_1;
  }
  else {
    local_90 = *(undefined4 **)(param_2 + 4);
  }
  iVar5 = catalog_find(local_90);
  iVar6 = count_chars("mississippi",0x73);
  copy_upper(auStack_2c,"shapes");
  iVar7 = str_hash(auStack_2c);
  dVar28 = 0.25;
  uVar29 = 0x3ff00000;
  lerp(0x3ff0000000000000,0x4014000000000000);
  dVar27 = dVar28;
  scale_f(CONCAT44(uVar29,0x3fc00000));
  dVar28 = dVar28 + (double)SUB84(dVar27,0);
  dVar27 = dVar28;
  poly((double)param_1);
  iVar8 = float_to_int_clamped((double)param_1 * 400.5);
  iVar9 = flags_pack(1,5,param_1);
  iVar10 = flags_bump(auStack_54);
  iVar11 = sum_all(4,1,2,3,param_1);
  iVar12 = find_pair(auStack_40,5,0x19);
  iVar13 = nested_switch(param_1,1);
  iVar14 = goto_retry(param_1 * 0x14);
  iVar15 = dispatch(param_1 % 3,6,7);
  local_78 = 0;
  for (local_7c = 0; local_7c < param_1 + 3; local_7c = local_7c + 1) {
    local_78 = list_push(local_78,local_7c * local_7c);
  }
  iVar16 = list_sum(local_78);
  list_free(local_78);
  iVar17 = fib(param_1 + 8);
  iVar18 = mul64(g_big,DAT_0009bb2c,param_1,param_1 >> 0x1f);
  iVar19 = div64(g_big,DAT_0009bb2c,param_1,param_1 >> 0x1f);
  iVar20 = mod64(g_big,DAT_0009bb2c,1000,0);
  iVar21 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar22 = next_id();
  iVar23 = next_id();
  iVar24 = table_lookup(param_1);
  uVar25 = iVar1 + iVar2 + iVar3 + iVar4 + (int)(float)in_f0_1 + (int)dVar26 + iVar5 + iVar6 + iVar7
           + (int)(dVar28 + dVar27) + iVar8 + iVar9 + iVar10 + iVar11 + iVar12 + iVar13 + iVar14 +
           iVar15 + iVar16 + iVar17 + iVar18 + iVar19 + iVar20 + iVar21 +
           iVar22 + iVar23 + iVar24 + g_counter;
  log_value("total",uVar25);
  if (__stack_chk_guard != local_c) {
                    /* WARNING: Subroutine does not return */
    __chk_fail();
  }
  return uVar25 & 0xff;
}

