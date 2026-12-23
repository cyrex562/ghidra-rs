
uint main(uint param_1,long param_2)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  int iVar9;
  undefined4 *puVar10;
  uint uVar11;
  int iVar12;
  undefined1 local_d8 [32];
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  double local_a0;
  undefined4 local_94;
  int local_90;
  int local_8c;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  int local_74;
  int local_70;
  int local_6c;
  int local_68;
  int local_64;
  int local_60;
  int local_5c;
  double local_58;
  long local_50;
  double local_48;
  double local_40;
  float local_38;
  float local_34;
  
  local_b8 = 0;
  uStack_b4 = 0;
  uStack_b0 = 4;
  uStack_ac = 3;
  local_94 = 0x35;
  local_8c = rect_area(_L__const_main_r);
  rect_grow(&local_b8,param_1);
  local_90 = rect_area(&local_b8);
  local_58 = (double)catalog_total();
  if ((int)param_1 < 2) {
    puVar10 = &_L_str_1;
  }
  else {
    puVar10 = *(undefined4 **)(param_2 + 8);
  }
  local_88 = catalog_find(puVar10);
  local_84 = count_chars("mississippi",0x73);
  copy_upper(local_d8,"shapes");
  local_80 = str_hash(local_d8);
  local_7c = flags_bump(&local_94);
  iVar9 = 0;
  iVar2 = sum_all(4,1,2,3,param_1);
  local_78 = find_pair(&DAT_00100de0,5,0x19);
  local_74 = goto_retry(param_1 * 0x14);
  local_50 = (long)(int)param_1;
  local_70 = dispatch((int)param_1 % 3,6,7);
  if ((int)param_1 < -2) {
    uVar8 = 0;
  }
  else {
    iVar12 = param_1 + 2;
    if (iVar12 < 1) {
      iVar12 = 0;
    }
    uVar8 = 0;
    do {
      uVar8 = list_push(uVar8,iVar9 * iVar9);
      iVar9 = iVar9 + 1;
    } while (iVar12 + 1 != iVar9);
  }
  local_6c = nested_switch(param_1,1);
  local_64 = flags_pack(1,5,param_1);
  local_48 = (double)(int)param_1;
  local_68 = float_to_int_clamped(SUB84(local_48 * 400.5,0));
  local_40 = (double)poly(SUB84(local_48,0));
  local_34 = (float)scale_f(0x3fc00000,param_1);
  local_a0 = (double)lerp(0,0x4014000000000000,0x3fd0000000000000);
  local_38 = (float)union_float_bits(0x3f800000);
  uVar3 = union_swap(0x11223344);
  local_48 = (double)CONCAT44(local_48._4_4_,uVar3);
  local_60 = point_dist2((ulong)param_1 | 0x200000000,(ulong)(param_1 + 1) << 0x20 | 5);
  local_38 = (float)(int)local_38;
  local_5c = (int)local_58;
  local_58 = (double)CONCAT44(local_58._4_4_,(int)((double)local_34 + local_a0 + local_40));
  uVar3 = list_sum(uVar8);
  local_40 = (double)CONCAT44(local_40._4_4_,uVar3);
  list_free(uVar8);
  local_34 = (float)fib(param_1 + 8);
  lVar1 = local_50;
  uVar8 = g_big;
  iVar9 = mul64(g_big,local_50);
  iVar12 = div64(uVar8,lVar1);
  iVar4 = mod64(uVar8,1000);
  iVar5 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar6 = next_id();
  uVar3 = next_id();
  local_50 = CONCAT44(local_50._4_4_,uVar3);
  iVar7 = table_lookup(param_1);
  uVar11 = iVar2 + local_78 + local_74 + local_70 + local_6c + local_64 +
           local_90 + local_8c + local_88 + local_84 + local_80 + local_7c + local_5c +
           (int)local_38 + local_48._0_4_ + local_60 + local_68 + local_40._0_4_ + (int)local_34 +
           iVar5 + iVar6 + iVar4 + iVar12 + iVar9 + (int)local_50 + local_58._0_4_ + iVar7 +
           g_counter;
  log_value("total",uVar11);
  return uVar11 & 0xff;
}

