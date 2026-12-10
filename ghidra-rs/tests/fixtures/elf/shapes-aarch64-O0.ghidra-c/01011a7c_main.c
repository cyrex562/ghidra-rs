
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(int param_1,long param_2)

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
  float fVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  undefined *local_d0;
  int local_ac;
  undefined8 local_a8;
  undefined4 local_74;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined8 uStack_58;
  undefined4 local_50;
  undefined1 auStack_48 [32];
  long local_28;
  
  local_28 = ___stack_chk_guard;
  uStack_68 = 0x300000004;
  local_70 = 0;
  local_74 = 0x35;
  uStack_58 = 0x1000000009;
  local_60 = 0x400000001;
  local_50 = 0x19;
  iVar2 = point_dist2(CONCAT44(2,param_1),CONCAT44(param_1 + 1,5));
  iVar3 = rect_area(&local_70);
  rect_grow(&local_70,param_1);
  iVar4 = rect_area(&local_70);
  iVar5 = union_swap(0x11223344);
  fVar26 = (float)union_float_bits(0x3f800000);
  dVar28 = (double)catalog_total();
  if (param_1 < 2) {
    local_d0 = &DAT_0100062f;
  }
  else {
    local_d0 = *(undefined **)(param_2 + 8);
  }
  iVar6 = catalog_find(local_d0);
  iVar7 = count_chars("mississippi",0x73);
  copy_upper(auStack_48,"shapes");
  iVar8 = str_hash(auStack_48);
  dVar29 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar27 = (float)scale_f(0x3fc00000,param_1);
  dVar30 = (double)poly((double)param_1);
  iVar9 = float_to_int_clamped((double)param_1 * 400.5);
  iVar10 = flags_pack(1,5,param_1);
  iVar11 = flags_bump(&local_74);
  iVar12 = sum_all(4,1,2,3,param_1);
  iVar13 = find_pair(&local_60,5,0x19);
  iVar14 = nested_switch(param_1,1);
  iVar15 = goto_retry(param_1 * 0x14);
  iVar16 = dispatch(param_1 % 3,6,7);
  local_a8 = 0;
  for (local_ac = 0; local_ac < param_1 + 3; local_ac = local_ac + 1) {
    local_a8 = list_push(local_a8,local_ac * local_ac);
  }
  iVar17 = list_sum(local_ac - (param_1 + 3),local_a8);
  list_free(local_a8);
  iVar18 = fib(param_1 + 8);
  iVar19 = mul64(g_big,(long)param_1);
  iVar20 = div64(g_big,(long)param_1);
  iVar21 = mod64(g_big,1000);
  iVar22 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup(param_1);
  uVar1 = iVar2 + iVar3 + iVar4 + iVar5 + (int)fVar26 + (int)dVar28 + iVar6 + iVar7 + iVar8 +
          (int)(dVar29 + (double)fVar27 + dVar30) + iVar9 + iVar10 + iVar11 + iVar12 +
          iVar13 + iVar14 + iVar15 + iVar16 + iVar17 + iVar18 + iVar19 + iVar20 + iVar21 + iVar22 +
          iVar23 + iVar24 + iVar25 + g_counter;
  log_value("total",uVar1);
  if (___stack_chk_guard - local_28 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_28);
  }
  return uVar1 & 0xff;
}

