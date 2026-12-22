
ulong _main(ulong param_1,long param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  float *unaff_r2;
  long lVar14;
  long lVar15;
  float *pfVar16;
  long lVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long lVar21;
  long lVar22;
  long lVar23;
  ulong uVar24;
  long lVar25;
  undefined8 uVar26;
  long lVar27;
  long lVar28;
  long lVar29;
  long lVar30;
  long lVar31;
  long lVar32;
  long lVar33;
  long lVar34;
  long lVar35;
  long lVar36;
  long lVar37;
  long lVar38;
  long lVar39;
  int iVar40;
  long lVar41;
  int iVar42;
  undefined8 uVar43;
  undefined4 uVar44;
  double dVar45;
  undefined4 uVar46;
  undefined8 in_vs1;
  undefined8 uVar47;
  undefined8 extraout_f1;
  undefined8 uVar48;
  undefined1 in_vs2 [16];
  undefined8 in_vs27;
  double in_vs28;
  double in_vs29;
  double in_vs30;
  undefined8 unaff_f30;
  undefined8 in_vs31;
  undefined1 auStack_f4 [32];
  undefined4 local_d4;
  undefined8 local_d0;
  undefined8 uStack_c8;
  
                    /* local function entry for global function main at {@address 00101190} */
  uVar43 = *(undefined8 *)(unaff_r2 + 0x10);
  local_d4 = 0x35;
  auVar1._8_4_ = (int)*(undefined8 *)(unaff_r2 + 0xe);
  auVar1._0_8_ = uVar43;
  auVar1._12_4_ = (int)((ulong)*(undefined8 *)(unaff_r2 + 0xe) >> 0x20);
  local_d0 = auVar1._8_8_;
  uStack_c8 = uVar43;
  lVar14 = rect_area(unaff_r2 + 0xe);
  rect_grow(&local_d0,param_1);
  lVar15 = rect_area(&local_d0);
  uVar47 = catalog_total();
  iVar42 = (int)param_1;
  pfVar16 = unaff_r2;
  if (1 < iVar42) {
    pfVar16 = *(float **)(param_2 + 8);
  }
  lVar17 = catalog_find(pfVar16);
  lVar18 = count_chars((long)unaff_r2 + 0x2b,0x73);
  copy_upper(auStack_f4,unaff_r2 + 9);
  lVar19 = str_hash(auStack_f4);
  lVar20 = flags_bump(&local_d4);
  lVar21 = sum_all(4,1,2,3,param_1);
  lVar22 = find_pair(unaff_r2 + 0x12,5,0x19);
  lVar23 = goto_retry((long)(iVar42 * 0x14));
  uVar24 = (long)iVar42 / 3 + ((long)iVar42 >> 0x3f);
  uVar24 = (uVar24 & 0xffffffff) + ((uVar24 & 0xffffffff) >> 0x1f);
  lVar25 = dispatch((long)(iVar42 - ((int)uVar24 + (int)((uVar24 & 0xffffffff) << 1))),6,7);
  uVar26 = 0;
  if (-3 < iVar42) {
    iVar40 = 0;
    lVar41 = (param_1 + 2 & ~(long)((int)(param_1 + 2) >> 0x1f) & 0xffffffff) + 1;
    uVar26 = 0;
    do {
      uVar26 = list_push(uVar26,iVar40 * iVar40);
      lVar41 = lVar41 + -1;
      iVar40 = iVar40 + 1;
    } while (lVar41 != 0);
  }
  lVar41 = nested_switch(param_1,1);
  lVar27 = flags_pack(1,5,param_1);
  auVar2._8_4_ = iVar42;
  auVar2._0_8_ = uVar43;
  auVar2._12_4_ = iVar42 >> 0x1f;
  auVar11._8_8_ = unaff_f30;
  auVar11._0_8_ = in_vs30;
  xscvsxddpOp(auVar2,auVar11);
  dVar45 = (double)*unaff_r2;
  auVar3._8_4_ = SUB84(dVar45,0);
  auVar3._0_8_ = uVar43;
  auVar3._12_4_ = (int)((ulong)dVar45 >> 0x20);
  auVar8._8_8_ = extraout_f1;
  auVar8._0_8_ = in_vs1;
  auVar12._8_8_ = unaff_f30;
  auVar12._0_8_ = in_vs30;
  xsmuldpOp(auVar12,auVar3,auVar8);
  lVar28 = float_to_int_clamped();
  poly();
  uVar48 = scale_f((double)*unaff_r2,unaff_r2,param_1);
  auVar1 = ZEXT416(1);
  auVar2 = ZEXT416(5);
  auVar9._8_8_ = uVar48;
  auVar9._0_8_ = in_vs1;
  xvcvsxwdpOp(auVar1 | auVar1 << 0x20 | auVar1 << 0x40 | auVar1 << 0x60,auVar9);
  xvcvsxwdpOp(auVar2 | auVar2 << 0x20 | auVar2 << 0x40 | auVar2 << 0x60,in_vs2);
  lerp();
  uVar48 = union_float_bits(0x3f800000);
  lVar29 = union_swap(0x11223344);
  lVar30 = point_dist2(param_1 & 0xffffffff | 0x200000000,param_1 + 1 << 0x20 | 5);
  uVar46 = (undefined4)((ulong)dVar45 >> 0x20);
  uVar44 = SUB84(dVar45,0);
  auVar4._8_4_ = uVar44;
  auVar4._0_8_ = uVar43;
  auVar4._12_4_ = uVar46;
  auVar10._8_8_ = uVar48;
  auVar10._0_8_ = in_vs27;
  xscvdpsxwsOp(auVar10,auVar4);
  auVar5._8_4_ = uVar44;
  auVar5._0_8_ = uVar43;
  auVar5._12_4_ = uVar46;
  auVar13._8_8_ = uVar47;
  auVar13._0_8_ = in_vs31;
  xscvdpsxwsOp(auVar13,auVar5);
  in_vs30 = in_vs30 + in_vs28 + in_vs29;
  auVar6._8_4_ = uVar44;
  auVar6._0_8_ = in_vs30;
  auVar6._12_4_ = uVar46;
  auVar7._8_4_ = uVar44;
  auVar7._0_8_ = in_vs30;
  auVar7._12_4_ = uVar46;
  xscvdpsxwsOp(auVar6,auVar7);
  lVar31 = list_sum(uVar26);
  list_free(uVar26);
  lVar32 = fib((long)(iVar42 + 8));
  uVar43 = *(undefined8 *)unaff_r2;
  lVar33 = mul64(uVar43,param_1);
  lVar34 = div64(uVar43,param_1);
  lVar35 = mod64(uVar43,1000);
  lVar36 = shifts((long)-(int)((param_1 & 0xffffffff) << 6),0x80000000,param_1);
  lVar37 = next_id();
  lVar38 = next_id();
  lVar39 = table_lookup(param_1);
  uVar24 = lVar15 + lVar14 + ((ulong)dVar45 & 0xffffffff) + lVar17 + lVar18 + lVar19 + lVar20 +
           lVar21 + lVar22 + lVar23 + lVar25 + lVar41 + lVar27 + lVar28 +
           ((ulong)dVar45 & 0xffffffff) + lVar29 + lVar30 + ((ulong)dVar45 & 0xffffffff) + lVar31 +
           lVar32 + lVar36 + lVar37 + lVar34 + lVar33 + lVar35 + lVar38 + lVar39 +
           (ulong)(uint)*unaff_r2;
  log_value((long)unaff_r2 + 0x11,(long)(int)uVar24);
  return uVar24 & 0xff;
}

