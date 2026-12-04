
uint main(uint param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  long in_FS_OFFSET;
  float extraout_XMM0_Da;
  float fVar13;
  double dVar14;
  double dVar15;
  double dVar16;
  double dVar17;
  ushort local_8c [2];
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined4 local_68;
  undefined1 local_58 [40];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_68 = 0x19;
  local_88 = 0;
  uStack_80 = 0x300000004;
  local_8c[0] = local_8c[0] & 0xf | 0x30;
  local_78 = 0x400000001;
  uStack_70 = 0x1000000009;
  iVar1 = point_dist2((ulong)param_1 | 0x200000000,(ulong)(param_1 + 1) << 0x20 | 5);
  rect_area(&local_88,param_1);
  iVar2 = rect_grow();
  iVar1 = iVar1 + iVar2;
  iVar2 = rect_area();
  iVar1 = iVar1 + iVar2;
  union_swap(0x11223344);
  iVar2 = union_float_bits(0x3f800000);
  dVar14 = (double)catalog_total(&DAT_00402013);
  iVar3 = catalog_find();
  iVar4 = count_chars("mississippi",0x73);
  copy_upper(local_58,"shapes");
  iVar5 = str_hash(local_58,5);
  dVar15 = (double)lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000,param_1);
  fVar13 = (float)scale_f();
  dVar15 = (double)fVar13 + dVar15;
  dVar17 = (double)(int)param_1;
  dVar16 = (double)poly(dVar17,1);
  iVar12 = (int)(dVar15 + dVar16);
  iVar6 = float_to_int_clamped(dVar17 * 400.5);
  iVar6 = iVar12 + (int)dVar14 + iVar3 + (int)extraout_XMM0_Da + iVar2 + iVar1 + iVar4 + iVar5 +
          iVar6;
  iVar1 = flags_pack();
  iVar2 = flags_bump(local_8c,1);
  iVar3 = sum_all(4);
  iVar4 = find_pair(&local_78,5,0x19);
  iVar5 = nested_switch(param_1,1);
  iVar12 = goto_retry(param_1 * 0x14,6);
  iVar7 = dispatch();
  if ((int)param_1 < -2) {
    uVar8 = 0;
  }
  else {
    iVar9 = 0;
    uVar8 = 0;
    do {
      iVar11 = iVar9 * iVar9;
      iVar9 = iVar9 + 1;
      uVar8 = list_push(uVar8,iVar11);
    } while (iVar9 <= (int)(param_1 + 2));
  }
  iVar9 = list_sum();
  list_free(uVar8);
  iVar11 = fib(param_1 + 8,(long)(int)param_1);
  iVar11 = iVar4 + iVar5 + iVar12 + iVar1 + iVar2 + iVar6 + iVar3 + iVar7 + iVar9 + iVar11;
  iVar1 = mul64(g_big);
  iVar2 = div64();
  iVar3 = mod64();
  iVar4 = shifts(param_1 * -0x40,0x80000000,(ulong)param_1);
  iVar5 = next_id(param_1);
  iVar6 = next_id();
  iVar12 = table_lookup();
  uVar10 = iVar5 + iVar6 + iVar12 + g_counter + iVar1 + iVar2 + iVar3 + iVar11 + iVar4;
  log_value("total",uVar10);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar10 & 0xff;
}

