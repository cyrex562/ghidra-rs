
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint entry(uint param_1,long param_2)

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
  char *pcVar10;
  uint uVar11;
  int iVar12;
  undefined1 local_d8 [40];
  undefined8 local_b0;
  undefined8 local_a8;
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
  
  local_a8 = 0x300000004;
  local_b0 = 0;
  local_94 = 0x35;
  local_8c = _rect_area(&DAT_1000023f0);
  _rect_grow(&local_b0,param_1);
  local_90 = _rect_area(&local_b0);
  local_58 = (double)_catalog_total();
  if ((int)param_1 < 2) {
    pcVar10 = "nut";
  }
  else {
    pcVar10 = *(char **)(param_2 + 8);
  }
  local_88 = _catalog_find(pcVar10);
  local_84 = _count_chars("mississippi",0x73);
  _copy_upper(local_d8,"shapes");
  local_80 = _str_hash(local_d8);
  local_7c = _flags_bump(&local_94);
  iVar9 = 0;
  iVar2 = _sum_all(4,1,2,3,param_1);
  local_78 = _find_pair(&DAT_100002490,5,0x19);
  local_74 = _goto_retry(param_1 * 0x14);
  local_50 = (long)(int)param_1;
  local_70 = _dispatch((int)param_1 % 3,6,7);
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
      uVar8 = _list_push(uVar8,iVar9 * iVar9);
      iVar9 = iVar9 + 1;
    } while (iVar12 + 1 != iVar9);
  }
  local_6c = _nested_switch(param_1,1);
  local_64 = _flags_pack(1,5,param_1);
  local_48 = (double)(int)param_1;
  local_68 = _float_to_int_clamped(local_48 * 400.5);
  local_40 = (double)_poly(local_48);
  local_34 = (float)_scale_f(0x3fc00000,param_1);
  local_a0 = (double)_lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  local_38 = (float)_union_float_bits(0x3f800000);
  uVar3 = _union_swap(0x11223344);
  local_48 = (double)CONCAT44(local_48._4_4_,uVar3);
  local_60 = _point_dist2((ulong)param_1 | 0x200000000,(ulong)(param_1 + 1) << 0x20 | 5);
  local_38 = (float)(int)local_38;
  local_5c = (int)local_58;
  local_58 = (double)CONCAT44(local_58._4_4_,(int)((double)local_34 + local_a0 + local_40));
  uVar3 = _list_sum(uVar8);
  local_40 = (double)CONCAT44(local_40._4_4_,uVar3);
  _list_free(uVar8);
  local_34 = (float)_fib(param_1 + 8);
  lVar1 = local_50;
  uVar8 = _g_big;
  iVar9 = _mul64(_g_big,local_50);
  iVar12 = _div64(uVar8,lVar1);
  iVar4 = _mod64(uVar8,1000);
  iVar5 = _shifts(param_1 * -0x40,0x80000000,param_1);
  iVar6 = _next_id();
  uVar3 = _next_id();
  local_50 = CONCAT44(local_50._4_4_,uVar3);
  iVar7 = _table_lookup(param_1);
  uVar11 = iVar2 + local_78 + local_74 + local_70 + local_6c + local_64 +
           local_90 + local_8c + local_88 + local_84 + local_80 + local_7c + local_5c +
           (int)local_38 + local_48._0_4_ + local_60 + local_68 + local_40._0_4_ + (int)local_34 +
           iVar5 + iVar6 + iVar4 + iVar12 + iVar9 + (int)local_50 + local_58._0_4_ + iVar7 +
           __g_counter;
  _log_value("total",uVar11);
  return uVar11 & 0xff;
}

