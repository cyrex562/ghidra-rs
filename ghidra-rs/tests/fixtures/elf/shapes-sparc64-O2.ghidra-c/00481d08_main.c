
/* WARNING: Removing unreachable block (ram,0x00481d68) */
/* WARNING: Removing unreachable block (ram,0x00481d78) */
/* WARNING: Removing unreachable block (ram,0x00481db8) */
/* WARNING: Removing unreachable block (ram,0x00481ddc) */
/* WARNING: Removing unreachable block (ram,0x00481e08) */
/* WARNING: Removing unreachable block (ram,0x00481e34) */
/* WARNING: Removing unreachable block (ram,0x00481ea8) */
/* WARNING: Removing unreachable block (ram,0x00481edc) */
/* WARNING: Removing unreachable block (ram,0x00481f14) */
/* WARNING: Removing unreachable block (ram,0x00481f68) */
/* WARNING: Removing unreachable block (ram,0x00481f84) */
/* WARNING: Removing unreachable block (ram,0x00482004) */
/* WARNING: Removing unreachable block (ram,0x0048201c) */
/* WARNING: Removing unreachable block (ram,0x0048204c) */
/* WARNING: Removing unreachable block (ram,0x00482078) */
/* WARNING: Removing unreachable block (ram,0x00482088) */
/* WARNING: Removing unreachable block (ram,0x0048214c) */
/* WARNING: Removing unreachable block (ram,0x00481d08) */
/* WARNING: Removing unreachable block (ram,0x00482094) */
/* WARNING: Removing unreachable block (ram,0x00482080) */
/* WARNING: Removing unreachable block (ram,0x0048205c) */
/* WARNING: Removing unreachable block (ram,0x0048203c) */
/* WARNING: Removing unreachable block (ram,0x00482010) */
/* WARNING: Removing unreachable block (ram,0x00481fb4) */
/* WARNING: Removing unreachable block (ram,0x00481f74) */
/* WARNING: Removing unreachable block (ram,0x00481f30) */
/* WARNING: Removing unreachable block (ram,0x00481f08) */
/* WARNING: Removing unreachable block (ram,0x00481ec8) */
/* WARNING: Removing unreachable block (ram,0x00481e68) */
/* WARNING: Removing unreachable block (ram,0x00481e24) */
/* WARNING: Removing unreachable block (ram,0x00481de8) */
/* WARNING: Removing unreachable block (ram,0x00481dd4) */
/* WARNING: Removing unreachable block (ram,0x00481da0) */
/* WARNING: Removing unreachable block (ram,0x00481d70) */
/* WARNING: Removing unreachable block (ram,0x00481d54) */

ulonglong main(double param_1,longlong param_2,longlong param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  char *pcVar4;
  undefined1 *puVar5;
  undefined4 *puVar6;
  longlong lVar7;
  undefined1 *puVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  longlong lVar14;
  ulonglong uVar15;
  longlong lVar16;
  longlong lVar17;
  longlong lVar18;
  longlong lVar19;
  longlong lVar20;
  longlong lVar21;
  longlong lVar22;
  longlong lVar23;
  int iVar24;
  int iVar26;
  ulonglong uVar25;
  longlong lVar27;
  int iVar28;
  float fVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  undefined1 auStackX_7cb [32];
  undefined4 local_res7eb [3];
  undefined8 local_res7f7;
  
  puVar1 = &_L__const_main_r;
  local_res7f7 = 0x400000003;
  local_res7eb[1] = 0;
  local_res7eb[2] = 0;
  local_res7eb[0] = 0xa0030000;
  rect_area();
  puVar2 = local_res7eb + 1;
  rect_grow(puVar2,param_2);
  rect_area();
  catalog_total();
  iVar24 = (int)param_2;
  if (iVar24 < 2) {
    puVar3 = &_L_str_1;
  }
  else {
    puVar3 = *(undefined4 **)(param_3 + 8);
  }
  catalog_find();
  pcVar4 = "mississippi";
  count_chars("mississippi",0x73);
  puVar5 = auStackX_7cb;
  copy_upper(puVar5,"shapes");
  str_hash();
  puVar6 = local_res7eb;
  flags_bump();
  lVar23 = (longlong)iVar24;
  lVar7 = 4;
  sum_all(4,1,2,3,lVar23);
  puVar8 = _L__const_main_pairs;
  find_pair(_L__const_main_pairs,5,0x19);
  lVar9 = (longlong)(iVar24 * 0x14);
  goto_retry();
  lVar10 = (longlong)(iVar24 % 3);
  dispatch(lVar10,6,7);
  lVar27 = 0;
  if (-3 < iVar24) {
    iVar26 = 0;
    lVar27 = 0;
    iVar28 = 0;
    if (0 < iVar24 + 2) {
      iVar28 = iVar24 + 2;
    }
    do {
      list_push(lVar27,iVar26 * iVar26);
      iVar26 = iVar26 + 1;
    } while (iVar28 + 1 != iVar26);
  }
  lVar11 = lVar23;
  nested_switch(lVar23,1);
  lVar12 = 1;
  flags_pack(1,5,lVar23);
  dVar30 = (double)iVar24;
  lVar13 = lVar12;
  float_to_int_clamped(dVar30 * 400.5);
  poly();
  fVar29 = (float)((ulonglong)dVar30 >> 0x20);
  scale_f();
  dVar31 = 1.0;
  lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  dVar32 = dVar31;
  union_float_bits(0x3f800000);
  lVar14 = 0x11223344;
  union_swap(0x11223344);
  uVar15 = param_2 << 0x20 | 2;
  point_dist2(uVar15,param_2 + 1U & 0xffffffff | 0x500000000);
  lVar16 = lVar27;
  list_sum(lVar27);
  list_free(lVar27);
  lVar17 = (longlong)(iVar24 + 8);
  fib(lVar17);
  lVar27 = g_big;
  lVar18 = g_big;
  mul64(g_big,lVar23);
  lVar19 = lVar27;
  div64(lVar27,lVar23);
  mod64(lVar27,1000);
  lVar20 = (longlong)(iVar24 * -0x40);
  shifts(lVar20,0x80000000,lVar23);
  lVar21 = lVar20;
  next_id();
  lVar22 = lVar21;
  next_id();
  table_lookup(lVar23);
  uVar25 = (ulonglong)g_counter;
  log_value("total",(longlong)
                    (int)(puVar8 + (longlong)
                                   ((longlong)puVar6 +
                                   (longlong)
                                   (puVar5 + (longlong)
                                             (pcVar4 + (longlong)puVar3 +
                                                       uVar25 + lVar23 + lVar22 + lVar19 + lVar18 +
                                                                                  lVar27 + lVar21 + 
                                                  lVar20 + lVar17 + lVar16 + ((ulonglong)
                                                                              (longlong)
                                                                              (dVar30 + dVar31 + (
                                                  double)fVar29) >> 0x20) +
                                                  uVar15 + lVar14 + (ulonglong)
                                                                    (uint)(int)(float)((ulonglong)
                                                                                       dVar32 >>
                                                                                      0x20) +
                                                                    lVar13 + lVar12 + lVar11 + 
                                                  lVar10 + lVar9 +
                                                  lVar7 + (longlong)puVar2 + (longlong)puVar1 +
                                                          ((ulonglong)(longlong)param_1 >> 0x20)))))
           );
  return (ulonglong)
         (puVar8 + (longlong)
                   ((longlong)puVar6 +
                   (longlong)
                   (puVar5 + (longlong)
                             (pcVar4 + (longlong)puVar3 +
                                       uVar25 + lVar23 + lVar22 + lVar19 + lVar18 + lVar27 +
                                                                  lVar21 + lVar20 + lVar17 + lVar16 
                                                  + ((ulonglong)
                                                     (longlong)(dVar30 + dVar31 + (double)fVar29) >>
                                                    0x20) + uVar15 + lVar14 + (ulonglong)
                                                                              (uint)(int)(float)((
                                                  ulonglong)dVar32 >> 0x20) +
                                                  lVar13 + lVar12 + lVar11 + lVar10 + lVar9 +
                                       lVar7 + (longlong)puVar2 + (longlong)puVar1 +
                                               ((ulonglong)(longlong)param_1 >> 0x20))))) & 0xff;
}

