
ulong main(ulong param_1,long param_2)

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
  undefined *puVar25;
  ulong uVar26;
  undefined8 uVar27;
  float fVar28;
  double dVar29;
  double dVar30;
  undefined1 in_v0 [16];
  undefined1 auVar31 [16];
  undefined8 extraout_var;
  undefined1 auVar32 [16];
  undefined8 extraout_var_00;
  undefined1 auVar33 [16];
  undefined1 in_v1 [16];
  undefined1 auVar34 [16];
  undefined1 in_v2 [16];
  undefined1 auVar35 [16];
  undefined1 uStack0000000000000000;
  undefined1 auStack_bc [32];
  undefined4 local_9c;
  undefined1 auStack_98 [24];
  
  auVar31 = vld(in_v0,0x1000560,0);
  auVar31 = vst(auVar31,&uStack0000000000000000,0xffffffffffffff68);
  local_9c = 0x35;
  iVar1 = rect_area(auVar31._0_8_,&DAT_ram_01000560);
  rect_grow(auStack_98,param_1);
  iVar2 = rect_area(auStack_98);
  dVar29 = (double)catalog_total();
  if ((long)param_1 < 2) {
    puVar25 = &DAT_ram_010005bc;
  }
  else {
    puVar25 = *(undefined **)(param_2 + 8);
  }
  iVar3 = catalog_find(puVar25);
  iVar4 = count_chars("mississippi",0x73);
  copy_upper(auStack_bc,"shapes");
  iVar5 = str_hash(auStack_bc);
  iVar6 = flags_bump(&local_9c);
  iVar7 = sum_all(4,1,2,3,param_1);
  iVar8 = find_pair(_L__const_main_pairs,5,0x19);
  iVar17 = (int)param_1;
  iVar9 = goto_retry((long)(iVar17 * 4 + (int)(param_1 << 4)));
  iVar10 = dispatch((long)(iVar17 + ((int)(param_1 * 0x55555556) +
                                    (int)(param_1 * 0x55555556 >> 0x1f)) * -3),6,7);
  if ((long)param_1 < -2) {
    uVar27 = 0;
  }
  else {
    iVar11 = 0;
    uVar27 = 0;
    do {
      uVar27 = list_push(uVar27,(long)(iVar11 * iVar11));
      iVar11 = iVar11 + 1;
    } while (((uint)(param_1 + 2) & ~(uint)((long)(param_1 + 2) >> 0x1f)) + 1 != iVar11);
  }
  iVar11 = nested_switch(param_1,1);
  iVar12 = flags_pack(1,5,param_1);
  auVar34._4_12_ = in_v1._4_12_;
  auVar34._0_4_ = iVar17;
  iVar13 = float_to_int_clamped((double)iVar17 * 400.5);
  auVar31._0_8_ = (double)poly((double)iVar17);
  auVar31._8_8_ = extraout_var;
  auVar32 = vldi(auVar31,0xfffffffffffffb78);
  auVar32._0_8_ = scale_f(auVar32._0_8_,param_1);
  auVar32._8_8_ = extraout_var_00;
  auVar33 = vldi(auVar32,0xfffffffffffffc70);
  auVar34 = vldi(auVar34,0xfffffffffffffc14);
  auVar35 = vldi(in_v2,0xfffffffffffffc50);
  dVar30 = (double)lerp(auVar33._0_8_,auVar34._0_8_,auVar35._0_8_);
  fVar28 = (float)union_float_bits(0x3f800000);
  iVar14 = union_swap(0x11223344);
  iVar15 = point_dist2(param_1 & 0xffffffff00000000,param_1 + 0x100000005);
  iVar16 = list_sum(uVar27);
  list_free(uVar27);
  iVar17 = fib((long)(iVar17 + 8));
  uVar27 = g_big;
  iVar18 = mul64(g_big,param_1);
  iVar19 = div64(uVar27,param_1);
  iVar20 = mod64(uVar27,1000);
  iVar21 = shifts((long)-(int)(param_1 << 6),0xffffffff80000000,param_1);
  iVar22 = next_id();
  iVar23 = next_id();
  iVar24 = table_lookup(param_1);
  uVar26 = (ulong)(iVar2 + iVar1 + (int)dVar29 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 +
                   iVar9 + iVar10 + iVar11 + iVar12 + iVar13 + (int)fVar28 + iVar14 + iVar15 +
                   (int)(auVar31._0_8_ + dVar30 + (double)(float)auVar32._0_8_) + iVar16 + iVar17 +
                   iVar21 + iVar22 + iVar19 + iVar18 + iVar20 + iVar23 + iVar24 + g_counter);
  log_value("total",uVar26);
  return uVar26 & 0xff;
}

