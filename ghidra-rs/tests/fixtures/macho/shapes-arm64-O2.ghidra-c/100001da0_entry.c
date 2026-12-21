
uint entry(ulong param_1,long param_2)

{
  uint uVar1;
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
  int iVar25;
  char *pcVar26;
  undefined8 uVar27;
  float fVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined1 auStack_d4 [32];
  undefined4 local_b4;
  undefined8 local_b0;
  undefined8 uStack_a8;
  
  uStack_a8 = 0x300000004;
  local_b0 = 0;
  local_b4 = 0x35;
  iVar2 = _rect_area();
  _rect_grow(&local_b0,param_1);
  iVar3 = _rect_area(&local_b0);
  dVar30 = (double)_catalog_total();
  iVar22 = (int)param_1;
  if (iVar22 < 2) {
    pcVar26 = "nut";
  }
  else {
    pcVar26 = *(char **)(param_2 + 8);
  }
  iVar4 = _catalog_find(pcVar26);
  iVar5 = _count_chars("mississippi",0x73);
  _copy_upper(auStack_d4,"shapes");
  iVar6 = _str_hash(auStack_d4);
  iVar7 = _flags_bump(&local_b4);
  iVar8 = _sum_all(4);
  iVar9 = _find_pair(&DAT_100002248,5,0x19);
  iVar10 = _goto_retry(iVar22 * 0x14);
  iVar11 = _dispatch(iVar22 % 3,6,7);
  if (iVar22 < -2) {
    uVar27 = 0;
  }
  else {
    iVar12 = 0;
    uVar27 = 0;
    do {
      uVar27 = _list_push(uVar27,iVar12 * iVar12);
      iVar12 = iVar12 + 1;
    } while ((iVar22 + 2U & ((int)(iVar22 + 2U) >> 0x1f ^ 0xffffffffU)) + 1 != iVar12);
  }
  iVar12 = _nested_switch(param_1,1);
  iVar13 = _flags_pack(1,5,param_1);
  iVar14 = _float_to_int_clamped((double)iVar22 * 400.5);
  dVar31 = (double)_poly((double)iVar22);
  fVar28 = (float)_scale_f(0x3fc00000,param_1);
  dVar32 = (double)_lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar29 = (float)_union_float_bits(0x3f800000);
  iVar15 = _union_swap(0x11223344);
  iVar16 = _point_dist2(param_1 & 0xffffffff | 0x200000000,(ulong)(iVar22 + 1) << 0x20 | 5);
  iVar17 = _list_sum(uVar27);
  _list_free(uVar27);
  iVar18 = _fib(iVar22 + 8);
  uVar27 = _g_big;
  iVar19 = _mul64(_g_big,(long)iVar22);
  iVar20 = _div64(uVar27,(long)iVar22);
  iVar21 = _mod64(uVar27,1000);
  iVar22 = _shifts(iVar22 * -0x40,0x80000000,param_1);
  iVar23 = _next_id();
  iVar24 = _next_id();
  iVar25 = _table_lookup(param_1);
  uVar1 = iVar3 + iVar2 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + (int)dVar30 +
          iVar10 + iVar11 + iVar12 + iVar13 + (int)fVar29 + iVar15 + iVar16 + iVar14 + iVar17 +
          iVar18 + iVar22 + iVar23 + iVar20 + iVar19 + iVar21 + iVar24 +
          (int)(dVar31 + dVar32 + (double)fVar28) + iVar25 + _g_counter;
  _log_value("total",uVar1);
  return uVar1 & 0xff;
}

