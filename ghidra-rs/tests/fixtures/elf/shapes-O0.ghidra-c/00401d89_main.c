
uint main(int param_1,long param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined *puVar4;
  long in_FS_OFFSET;
  float fVar5;
  double dVar6;
  double dVar7;
  ushort local_9c [2];
  int local_98;
  uint local_94;
  undefined8 local_90;
  int local_88;
  undefined4 uStack_84;
  undefined4 local_80;
  int iStack_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined1 local_48 [40];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uStack_84 = 2;
  local_80 = 5;
  iStack_7c = param_1 + 1;
  local_78 = 0;
  local_74 = 0;
  local_70 = 4;
  local_6c = 3;
  local_9c[0] = (ushort)((byte)local_9c[0] & 0xf1 | 5);
  local_9c[0] = local_9c[0] & 0xf | 0x30;
  local_9c[1] = 0;
  local_68 = 1;
  local_64 = 4;
  local_60 = 9;
  local_5c = 0x10;
  local_58 = 0x19;
  local_88 = param_1;
  iVar1 = point_dist2(CONCAT44(2,param_1),CONCAT44(iStack_7c,5));
  iVar2 = rect_area(&local_78);
  local_94 = iVar2 + iVar1;
  rect_grow(&local_78,param_1);
  iVar1 = rect_area(&local_78);
  local_94 = local_94 + iVar1;
  iVar1 = union_swap(0x11223344);
  fVar5 = (float)union_float_bits(0x3f800000);
  local_94 = local_94 + (int)fVar5 + iVar1;
  dVar6 = (double)catalog_total();
  if (param_1 < 2) {
    puVar4 = &DAT_0040305a;
  }
  else {
    puVar4 = *(undefined **)(param_2 + 8);
  }
  iVar1 = catalog_find(puVar4);
  local_94 = local_94 + iVar1 + (int)dVar6;
  iVar1 = count_chars("mississippi",0x73);
  local_94 = local_94 + iVar1;
  copy_upper(local_48,"shapes");
  iVar1 = str_hash(local_48);
  local_94 = local_94 + iVar1;
  dVar6 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar5 = (float)scale_f(0x3fc00000,param_1);
  dVar7 = (double)poly((double)param_1);
  local_94 = local_94 + (int)(dVar7 + (double)fVar5 + dVar6);
  iVar1 = float_to_int_clamped((double)param_1 * 400.5);
  local_94 = local_94 + iVar1;
  iVar1 = flags_pack(1,5,param_1);
  iVar2 = flags_bump(local_9c);
  local_94 = local_94 + iVar2 + iVar1;
  iVar1 = sum_all(4,1,2,3,param_1);
  local_94 = local_94 + iVar1;
  iVar1 = find_pair(&local_68,5,0x19);
  iVar2 = nested_switch(param_1,1);
  iVar3 = goto_retry(param_1 * 0x14);
  local_94 = local_94 + iVar3 + iVar1 + iVar2;
  iVar1 = dispatch(param_1 % 3,6,7);
  local_94 = local_94 + iVar1;
  local_90 = 0;
  for (local_98 = 0; local_98 <= param_1 + 2; local_98 = local_98 + 1) {
    local_90 = list_push(local_90,local_98 * local_98);
  }
  iVar1 = list_sum(local_90);
  local_94 = local_94 + iVar1;
  list_free(local_90);
  iVar1 = fib(param_1 + 8);
  local_94 = local_94 + iVar1;
  iVar1 = mul64(g_big,(long)param_1);
  iVar2 = div64(g_big,(long)param_1);
  iVar3 = mod64(g_big,1000);
  local_94 = local_94 + iVar3 + iVar1 + iVar2;
  iVar1 = shifts(param_1 * -0x40,0x80000000,param_1);
  local_94 = local_94 + iVar1;
  iVar1 = next_id();
  iVar2 = next_id();
  iVar3 = table_lookup(param_1);
  local_94 = local_94 + g_counter + iVar1 + iVar2 + iVar3;
  log_value("total",local_94);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_94 & 0xff;
}

