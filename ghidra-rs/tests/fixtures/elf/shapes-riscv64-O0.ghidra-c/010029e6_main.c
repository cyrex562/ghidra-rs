
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long main(int param_1,long param_2)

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
  int extraout_a1;
  float fVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  undefined *local_d0;
  int local_9c;
  undefined8 local_98;
  undefined4 local_64;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined4 local_40;
  undefined1 auStack_38 [32];
  long local_18;
  
  gp = &__global_pointer_;
  local_18 = ___stack_chk_guard;
  local_58 = 0x300000004;
  local_60 = 0;
  local_64 = 0x35;
  local_40 = 0x19;
  local_48 = 0x1000000009;
  local_50 = 0x400000001;
  iVar2 = point_dist2(CONCAT44(2,param_1),CONCAT44(param_1 + 1,5));
  iVar3 = rect_area();
  rect_grow(&local_60,(long)param_1);
  iVar4 = rect_area(&local_60);
  iVar5 = union_swap(0x11223344);
  fVar26 = (float)union_float_bits(0x3f800000);
  dVar28 = (double)catalog_total();
  if (param_1 < 2) {
    local_d0 = &DAT_ram_0100068b;
  }
  else {
    local_d0 = *(undefined **)(param_2 + 8);
  }
  iVar6 = catalog_find(local_d0);
  iVar7 = count_chars("mississippi",0x73);
  copy_upper(auStack_38,"shapes");
  iVar8 = str_hash(auStack_38);
  dVar29 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar27 = (float)scale_f(0x3fc00000,(long)param_1);
  dVar30 = (double)poly((double)param_1);
  iVar9 = float_to_int_clamped((double)param_1 * 400.5);
  iVar10 = flags_pack(1,5,(long)param_1);
  iVar11 = flags_bump(&local_64);
  iVar12 = sum_all(4,1,2,3,(long)param_1);
  iVar13 = find_pair(&local_50,5,0x19);
  iVar14 = nested_switch((long)param_1,1);
  iVar15 = goto_retry((long)(param_1 * 0x14));
  iVar16 = dispatch((long)(param_1 % 3),6,7);
  local_98 = 0;
  for (local_9c = 0; local_9c < param_1 + 3; local_9c = local_9c + 1) {
    local_98 = list_push(local_98,(long)(local_9c * local_9c));
  }
  iVar17 = list_sum(local_98);
  list_free(local_98);
  iVar18 = fib((long)(param_1 + 8));
  iVar19 = mul64(g_big,(long)param_1);
  iVar20 = div64(g_big,(long)param_1);
  iVar21 = mod64(g_big,1000);
  iVar22 = shifts((long)(param_1 * -0x40),0xffffffff80000000);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup((long)param_1);
  uVar1 = iVar2 + iVar3 + iVar4 + (int)fVar26 + iVar5 + iVar6 + (int)dVar28 + iVar7 + iVar8 +
          (int)(dVar29 + (double)fVar27 + dVar30) + iVar9 + iVar11 + iVar10 + iVar12 +
          iVar15 + iVar13 + iVar14 + iVar16 + iVar17 + iVar18 + iVar21 + iVar19 + iVar20 + iVar22 +
          g_counter + iVar23 + iVar24 + iVar25;
  log_value("total",(long)(int)uVar1);
  if (___stack_chk_guard == local_18) {
    return (long)(int)(uVar1 & 0xff);
  }
  iVar2 = FUN_ram_01002ff0();
  return (long)(iVar2 + extraout_a1);
}

