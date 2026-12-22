
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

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
  long lVar14;
  long lVar15;
  undefined8 uVar16;
  long lVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long lVar21;
  long lVar22;
  long lVar23;
  ulong uVar24;
  long lVar25;
  long lVar26;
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
  int iVar39;
  long lVar40;
  int iVar41;
  undefined8 uVar42;
  undefined4 uVar43;
  double dVar44;
  undefined4 uVar45;
  undefined8 in_vs1;
  undefined8 uVar46;
  undefined8 extraout_f1;
  undefined8 uVar47;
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
  
                    /* local function entry for global function main at {@address 01012fb0} */
  local_d4 = 0x35;
  auVar1._8_4_ = (int)_DAT_01020510;
  auVar1._0_8_ = _DAT_01020518;
  auVar1._12_4_ = (int)((ulong)_DAT_01020510 >> 0x20);
  local_d0 = auVar1._8_8_;
  uStack_c8 = _DAT_01020518;
  uVar42 = _DAT_01020518;
  lVar14 = rect_area(&DAT_01020510);
  rect_grow(&local_d0,param_1);
  lVar15 = rect_area(&local_d0);
  uVar46 = _catalog_total();
  iVar41 = (int)param_1;
  uVar16 = 0x10204d8;
  if (1 < iVar41) {
    uVar16 = *(undefined8 *)(param_2 + 8);
  }
  lVar17 = _catalog_find(uVar16);
  lVar18 = count_chars(0x1020503,0x73);
  _copy_upper(auStack_f4,0x10204fc);
  lVar19 = str_hash(auStack_f4);
  lVar20 = flags_bump(&local_d4);
  lVar21 = _sum_all(4,1,2,3,param_1);
  lVar22 = find_pair(0x1020520,5,0x19);
  lVar23 = goto_retry((long)(iVar41 * 0x14));
  uVar24 = (long)iVar41 / 3 + ((long)iVar41 >> 0x3f);
  uVar24 = (uVar24 & 0xffffffff) + ((uVar24 & 0xffffffff) >> 0x1f);
  lVar25 = _dispatch((long)(iVar41 - ((int)uVar24 + (int)((uVar24 & 0xffffffff) << 1))),6,7);
  uVar16 = 0;
  if (-3 < iVar41) {
    iVar39 = 0;
    lVar40 = (param_1 + 2 & ~(long)((int)(param_1 + 2) >> 0x1f) & 0xffffffff) + 1;
    uVar16 = 0;
    do {
      uVar16 = _list_push(uVar16,iVar39 * iVar39);
      lVar40 = lVar40 + -1;
      iVar39 = iVar39 + 1;
    } while (lVar40 != 0);
  }
  lVar40 = nested_switch(param_1,1);
  lVar26 = flags_pack(1,5,param_1);
  auVar2._8_4_ = iVar41;
  auVar2._0_8_ = uVar42;
  auVar2._12_4_ = iVar41 >> 0x1f;
  auVar11._8_8_ = unaff_f30;
  auVar11._0_8_ = in_vs30;
  xscvsxddpOp(auVar2,auVar11);
  dVar44 = (double)_DAT_00ff82b0;
  auVar3._8_4_ = SUB84(dVar44,0);
  auVar3._0_8_ = uVar42;
  auVar3._12_4_ = (int)((ulong)dVar44 >> 0x20);
  auVar8._8_8_ = extraout_f1;
  auVar8._0_8_ = in_vs1;
  auVar12._8_8_ = unaff_f30;
  auVar12._0_8_ = in_vs30;
  xsmuldpOp(auVar12,auVar3,auVar8);
  lVar27 = _float_to_int_clamped();
  poly();
  uVar47 = _scale_f((double)_DAT_00ff82a0,0xff8590,param_1);
  auVar1 = ZEXT416(1);
  auVar2 = ZEXT416(5);
  auVar9._8_8_ = uVar47;
  auVar9._0_8_ = in_vs1;
  xvcvsxwdpOp(auVar1 | auVar1 << 0x20 | auVar1 << 0x40 | auVar1 << 0x60,auVar9);
  xvcvsxwdpOp(auVar2 | auVar2 << 0x20 | auVar2 << 0x40 | auVar2 << 0x60,in_vs2);
  lerp();
  uVar47 = union_float_bits(0x3f800000);
  lVar28 = union_swap(0x11223344);
  lVar29 = point_dist2(param_1 & 0xffffffff | 0x200000000,param_1 + 1 << 0x20 | 5);
  uVar45 = (undefined4)((ulong)dVar44 >> 0x20);
  uVar43 = SUB84(dVar44,0);
  auVar4._8_4_ = uVar43;
  auVar4._0_8_ = uVar42;
  auVar4._12_4_ = uVar45;
  auVar10._8_8_ = uVar47;
  auVar10._0_8_ = in_vs27;
  xscvdpsxwsOp(auVar10,auVar4);
  auVar5._8_4_ = uVar43;
  auVar5._0_8_ = uVar42;
  auVar5._12_4_ = uVar45;
  auVar13._8_8_ = uVar46;
  auVar13._0_8_ = in_vs31;
  xscvdpsxwsOp(auVar13,auVar5);
  in_vs30 = in_vs30 + in_vs28 + in_vs29;
  auVar6._8_4_ = uVar43;
  auVar6._0_8_ = in_vs30;
  auVar6._12_4_ = uVar45;
  auVar7._8_4_ = uVar43;
  auVar7._0_8_ = in_vs30;
  auVar7._12_4_ = uVar45;
  xscvdpsxwsOp(auVar6,auVar7);
  lVar30 = list_sum(uVar16);
  _list_free(uVar16);
  lVar31 = _fib((long)(iVar41 + 8));
  uVar42 = _DAT_010305f8;
  lVar32 = mul64(_DAT_010305f8,param_1);
  lVar33 = div64(uVar42,param_1);
  lVar34 = mod64(uVar42,1000);
  lVar35 = shifts((long)-(int)((param_1 & 0xffffffff) << 6),0x80000000,param_1);
  lVar36 = _next_id();
  lVar37 = _next_id();
  lVar38 = _table_lookup(param_1);
  uVar24 = lVar15 + lVar14 + ((ulong)dVar44 & 0xffffffff) + lVar17 + lVar18 + lVar19 + lVar20 +
           lVar21 + lVar22 + lVar23 + lVar25 + lVar40 + lVar26 + lVar27 +
           ((ulong)dVar44 & 0xffffffff) + lVar28 + lVar29 + ((ulong)dVar44 & 0xffffffff) + lVar30 +
           lVar31 + lVar35 + lVar36 + lVar33 + lVar32 + lVar34 + lVar37 + lVar38 +
           (ulong)_DAT_010305f0;
  _log_value(0x10204e9,(long)(int)uVar24);
  return uVar24 & 0xff;
}

