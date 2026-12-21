
uint main(uint param_1,long param_2)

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
  undefined8 uVar23;
  int iVar24;
  uint uVar25;
  int iVar26;
  undefined *puVar27;
  long in_FS_OFFSET;
  float fVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined4 local_8c;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined4 local_68;
  undefined1 local_58 [40];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_8c = 0x35;
  local_88 = 0;
  uStack_80 = 0x300000004;
  local_68 = 0x19;
  local_78 = 0x400000001;
  uStack_70 = 0x1000000009;
  iVar1 = point_dist2((ulong)param_1 | 0x200000000,(ulong)(param_1 + 1) << 0x20 | 5);
  iVar2 = rect_area(&local_88);
  rect_grow(&local_88,param_1);
  iVar3 = rect_area(&local_88);
  iVar4 = union_swap(0x11223344);
  fVar28 = (float)union_float_bits(0x3f800000);
  dVar30 = (double)catalog_total();
  puVar27 = &DAT_00102007;
  if (1 < (int)param_1) {
    puVar27 = *(undefined **)(param_2 + 8);
  }
  iVar5 = catalog_find(puVar27);
  iVar6 = count_chars("mississippi",0x73);
  copy_upper(local_58,"shapes");
  iVar7 = str_hash(local_58);
  dVar31 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar29 = (float)scale_f(param_1);
  dVar32 = (double)poly((double)(int)param_1);
  iVar8 = float_to_int_clamped((double)(int)param_1 * 400.5);
  iVar9 = flags_pack(1,5,param_1);
  iVar10 = flags_bump(&local_8c);
  iVar11 = sum_all(4,1,2,3,param_1);
  iVar12 = find_pair(&local_78,5,0x19);
  iVar13 = nested_switch(param_1,1);
  iVar14 = goto_retry(param_1 * 0x14);
  iVar15 = dispatch((int)param_1 % 3,6,7);
  if ((int)param_1 < -2) {
    uVar23 = 0;
  }
  else {
    iVar24 = 0;
    uVar23 = 0;
    do {
      iVar26 = iVar24 * iVar24;
      iVar24 = iVar24 + 1;
      uVar23 = list_push(uVar23,iVar26);
    } while (iVar24 <= (int)(param_1 + 2));
  }
  iVar24 = list_sum();
  list_free(uVar23);
  iVar26 = fib(param_1 + 8);
  iVar16 = mul64(g_big,(long)(int)param_1);
  iVar17 = div64(g_big,(long)(int)param_1);
  iVar18 = mod64(g_big,1000);
  iVar19 = shifts(param_1 * -0x40,0x80000000,(ulong)param_1);
  iVar20 = next_id();
  iVar21 = next_id();
  iVar22 = table_lookup(param_1);
  uVar25 = iVar20 + iVar21 + iVar22 + g_counter +
           iVar12 + iVar13 + iVar14 +
           iVar9 + iVar10 +
           (int)dVar30 + iVar5 + (int)fVar28 + iVar4 + iVar1 + iVar2 + iVar3 + iVar6 + iVar7 +
           (int)(dVar32 + dVar31 + (double)fVar29) + iVar8 + iVar11 + iVar15 + iVar24 + iVar26 +
           iVar16 + iVar17 + iVar18 + iVar19;
  log_value("total",uVar25);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar25 & 0xff;
}

