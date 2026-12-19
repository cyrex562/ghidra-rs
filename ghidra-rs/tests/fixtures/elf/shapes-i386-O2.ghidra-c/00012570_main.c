
uint main(int param_1,int param_2)

{
  undefined *puVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  undefined4 uVar8;
  longdouble lVar9;
  undefined1 local_d4 [32];
  double local_b4;
  double local_ac;
  double local_a4;
  double local_9c;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  float local_80;
  int local_7c;
  int local_78;
  int local_74;
  int local_70;
  int local_6c;
  int local_68;
  int local_64;
  int local_60;
  int local_5c;
  int local_58;
  int local_54;
  int local_50;
  int local_4c;
  int local_48;
  int local_44;
  int local_40;
  int local_3c;
  int local_38;
  double local_34;
  double local_2c;
  int local_20;
  longdouble local_1c;
  
  local_88 = 3;
  local_8c = 4;
  local_90 = 0;
  local_94 = 0;
  local_84 = 0x35;
  local_78 = rect_area(&DAT_000103b0);
  rect_grow(&local_94,param_1);
  local_7c = rect_area(&local_94);
  lVar9 = (longdouble)catalog_total();
  local_b4 = (double)lVar9;
  if (param_1 < 2) {
    puVar1 = &DAT_0001046c;
  }
  else {
    puVar1 = *(undefined **)(param_2 + 4);
  }
  local_34 = local_b4;
  local_70 = catalog_find(puVar1);
  local_6c = count_chars("mississippi",0x73);
  copy_upper(local_d4,"shapes");
  local_68 = str_hash(local_d4);
  local_64 = flags_bump(&local_84);
  local_74 = sum_all(4,1,2,3,param_1);
  local_60 = find_pair(&DAT_00010458,5,0x19);
  local_5c = goto_retry(param_1 * 0x14);
  local_58 = dispatch(param_1 % 3,6,7);
  uVar8 = 0;
  if (-3 < param_1) {
    iVar2 = param_1 + 2;
    iVar7 = 0;
    if (iVar2 < 1) {
      iVar2 = 0;
    }
    local_1c = (longdouble)CONCAT64(local_1c._4_6_,iVar2 + 1);
    uVar8 = 0;
    do {
      uVar8 = list_push(uVar8,iVar7 * iVar7);
      iVar7 = iVar7 + 1;
    } while (local_1c._0_4_ != iVar7);
  }
  local_54 = nested_switch(param_1,1);
  local_50 = flags_pack(1,5,param_1);
  local_1c = (longdouble)CONCAT28(local_1c._8_2_,(double)param_1);
  local_4c = float_to_int_clamped((double)param_1 * 400.5);
  lVar9 = (longdouble)poly(local_1c._0_8_);
  local_ac = (double)lVar9;
  local_1c = (longdouble)scale_f(0x3fc00000,param_1);
  lVar9 = (longdouble)lerp(0,0x3ff00000,0,0x40140000,0,0x3fd00000);
  local_9c = (double)lVar9;
  local_2c = local_9c;
  lVar9 = (longdouble)union_float_bits(0x3f800000);
  local_80 = (float)lVar9;
  local_48 = union_swap(0x11223344);
  local_40 = point_dist2(param_1,2,5,param_1 + 1);
  local_44 = (int)local_80;
  local_3c = (int)local_34;
  local_a4 = (double)local_1c;
  local_34 = (double)CONCAT44(local_34._4_4_,(int)(local_2c + local_a4 + local_ac));
  uVar3 = list_sum(uVar8);
  local_2c = (double)CONCAT44(local_2c._4_4_,uVar3);
  list_free(uVar8);
  local_38 = fib(param_1 + 8);
  uVar8 = g_big;
  local_1c._0_4_ = DAT_00014b94;
  local_20 = mul64(g_big,DAT_00014b94,param_1,param_1 >> 0x1f);
  iVar2 = div64(uVar8,local_1c._0_4_,param_1,param_1 >> 0x1f);
  iVar2 = iVar2 + local_20;
  iVar7 = mod64(uVar8,local_1c._0_4_,1000,0);
  iVar4 = shifts(param_1 * -0x40,0x80000000,param_1);
  uVar8 = next_id();
  local_1c = (longdouble)CONCAT64(local_1c._4_6_,uVar8);
  local_20 = next_id();
  iVar5 = table_lookup(param_1);
  uVar6 = local_74 + local_60 + local_5c + local_58 + local_54 + local_50 + local_4c +
          local_7c + local_78 + local_70 + local_6c + local_68 + local_64 + local_3c + local_48 +
          local_40 + local_44 + local_2c._0_4_ + local_38 + iVar4 + local_1c._0_4_ + iVar7 + iVar2 +
          local_20 + iVar5 + local_34._0_4_ + g_counter;
  log_value("total",uVar6);
  return uVar6 & 0xff;
}

