
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(int param_1,int param_2)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  undefined4 uVar6;
  int iVar7;
  longdouble lVar8;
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
  
  uVar6 = 0x10a24;
  local_88 = 3;
  local_8c = 4;
  local_90 = 0;
  local_94 = 0;
  local_84 = 0x35;
  local_78 = rect_area(0x10a24);
  rect_grow(&local_94,param_1);
  local_7c = rect_area(&local_94);
  lVar8 = (longdouble)catalog_total();
  local_b4 = (double)lVar8;
  if (1 < param_1) {
    uVar6 = *(undefined4 *)(param_2 + 4);
  }
  local_34 = local_b4;
  local_70 = catalog_find(uVar6);
  local_6c = count_chars(0x10a24,0x73);
  copy_upper(local_d4,0x10a24);
  local_68 = str_hash(local_d4);
  local_64 = flags_bump(&local_84);
  local_74 = sum_all(4,1,2,3,param_1);
  local_60 = find_pair(0x10a3c,5,0x19);
  local_5c = goto_retry(param_1 * 0x14);
  local_58 = dispatch(param_1 % 3,6,7);
  uVar6 = 0;
  if (-3 < param_1) {
    iVar1 = param_1 + 2;
    iVar7 = 0;
    if (iVar1 < 1) {
      iVar1 = 0;
    }
    local_1c = (longdouble)CONCAT64(local_1c._4_6_,iVar1 + 1);
    uVar6 = 0;
    do {
      uVar6 = list_push(uVar6,iVar7 * iVar7);
      iVar7 = iVar7 + 1;
    } while (local_1c._0_4_ != iVar7);
  }
  local_54 = nested_switch(param_1,1);
  local_50 = flags_pack(1,5,param_1);
  local_1c = (longdouble)CONCAT28(local_1c._8_2_,(double)param_1);
  local_4c = float_to_int_clamped((double)param_1 * -1.5895179814985232e+34);
  lVar8 = (longdouble)poly(local_1c._0_8_);
  local_ac = (double)lVar8;
  local_1c = (longdouble)scale_f(0x3fc00000,param_1);
  lVar8 = (longdouble)lerp(0,0x3ff00000,0,0x40140000,0,0x3fd00000);
  local_9c = (double)lVar8;
  local_2c = local_9c;
  lVar8 = (longdouble)union_float_bits(0x3f800000);
  local_80 = (float)lVar8;
  local_48 = union_swap(0x11223344);
  local_40 = point_dist2(param_1,2,5,param_1 + 1);
  local_44 = (int)local_80;
  local_3c = (int)local_34;
  local_a4 = (double)local_1c;
  local_34 = (double)CONCAT44(local_34._4_4_,(int)(local_2c + local_a4 + local_ac));
  uVar2 = list_sum(uVar6);
  local_2c = (double)CONCAT44(local_2c._4_4_,uVar2);
  list_free(uVar6);
  local_38 = fib(param_1 + 8);
  iVar1 = iRam00000003;
  local_1c._0_4_ = _DAT_00000007;
  local_20 = mul64(iRam00000003,_DAT_00000007,param_1,param_1 >> 0x1f);
  iVar7 = div64(iVar1,local_1c._0_4_,param_1,param_1 >> 0x1f);
  iVar7 = iVar7 + local_20;
  iVar1 = mod64(iVar1,local_1c._0_4_,1000,0);
  iVar3 = shifts(param_1 * -0x40,0x80000000,param_1);
  uVar6 = next_id();
  local_1c = (longdouble)CONCAT64(local_1c._4_6_,uVar6);
  local_20 = next_id();
  iVar4 = table_lookup(param_1);
  uVar5 = local_74 + local_60 + local_5c + local_58 + local_54 + local_50 + local_4c +
          local_7c + local_78 + local_70 + local_6c + local_68 + local_64 + local_3c + local_48 +
          local_40 + local_44 + local_2c._0_4_ + local_38 + iVar3 + local_1c._0_4_ + iVar1 + iVar7 +
          local_20 + iVar4 + local_34._0_4_ + iRam00000003;
  log_value(0x10a24,uVar5);
  return uVar5 & 0xff;
}

