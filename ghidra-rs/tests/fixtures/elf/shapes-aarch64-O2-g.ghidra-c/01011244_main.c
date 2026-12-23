
int main(int argc,char **argv)

{
  longlong a;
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
  uint uVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  char *name;
  longlong lVar22;
  longlong lVar23;
  unsigned_long_long uVar24;
  node *head;
  float fVar25;
  float fVar26;
  double dVar27;
  double dVar28;
  double dVar29;
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  char acStack_c0 [32];
  rect local_a0;
  flags local_84;
  
                    /* Unresolved local var: rect r@[???]
                       Unresolved local var: flags f@[???]
                       Unresolved local var: char[32] buf@[DW_OP_breg31(sp): +64]
                       Unresolved local var: point p@[???]
                       Unresolved local var: point q@[???]
                       Unresolved local var: int total@[???]
                       Unresolved local var: node * head@[???]
                       Unresolved local var: int[5] pairs@[???] */
  local_84 = (flags)0x35;
  local_a0.hi.x = 4;
  local_a0.hi.y = 3;
  local_a0.lo.x = 0;
  local_a0.lo.y = 0;
  iVar1 = rect_area((rect *)&DAT_010005b4);
  rect_grow(&local_a0,argc);
  iVar2 = rect_area(&local_a0);
  dVar27 = catalog_total();
  if (argc < 2) {
    name = "nut";
  }
  else {
    name = argv[1];
  }
  iVar3 = catalog_find(name);
  iVar4 = count_chars("mississippi",'s');
  copy_upper(acStack_c0,"shapes");
  iVar5 = str_hash(acStack_c0);
  iVar6 = flags_bump(&local_84);
  iVar7 = sum_all(4,1,2,3,(ulong)(uint)argc);
  iVar8 = find_pair((int *)&DAT_0100058c,5,0x19);
  iVar9 = goto_retry(argc * 0x14);
  iVar10 = dispatch(argc % 3,6,7);
                    /* Unresolved local var: int i@[???] */
  if (argc < -2) {
    head = (node *)0x0;
  }
  else {
    iVar11 = 0;
    head = (node *)0x0;
    do {
      head = list_push(head,iVar11 * iVar11);
      iVar11 = iVar11 + 1;
    } while ((argc + 2U & ((int)(argc + 2U) >> 0x1f ^ 0xffffffffU)) + 1 != iVar11);
  }
  iVar11 = nested_switch(argc,1);
  uVar12 = flags_pack(1,5,argc);
  auVar30._0_8_ = (double)argc * 400.5;
  auVar30._8_8_ = 0;
  iVar13 = float_to_int_clamped((double)(float16)auVar30);
  auVar31._8_8_ = 0;
  auVar31._0_8_ = (double)argc;
  dVar28 = poly((double)(float16)auVar31);
  fVar25 = scale_f(1.5,argc);
  dVar29 = lerp((double)(float16)ZEXT816(0x3ff0000000000000),
                (double)(float16)ZEXT816(0x4014000000000000),
                (double)(float16)ZEXT816(0x3fd0000000000000));
  fVar26 = union_float_bits(0x3f800000);
  uVar14 = union_swap(0x11223344);
  iVar15 = point_dist2((point)((ulong)(uint)argc | 0x200000000),
                       (point)((ulong)(argc + 1) << 0x20 | 5));
  iVar16 = list_sum(head);
  list_free(head);
  iVar17 = fib(argc + 8);
  a = g_big;
  lVar22 = mul64(g_big,(long)argc);
  lVar23 = div64(a,(long)argc);
  uVar24 = mod64(a,1000);
  iVar18 = shifts(argc * -0x40,0x80000000,argc);
  iVar19 = next_id();
  iVar20 = next_id();
  iVar21 = table_lookup(argc);
  uVar12 = iVar2 + iVar1 + iVar3 + iVar4 + iVar5 + (int)dVar27 +
           iVar6 + iVar7 + iVar8 + iVar9 + iVar10 + iVar11 + uVar12 + (int)fVar26 + uVar14 + iVar13
           + iVar15 + iVar16 + iVar17 + iVar18 + iVar19 + (int)lVar23 + (int)lVar22 + (int)uVar24 +
           iVar20 + iVar21 + g_counter + (int)(dVar28 + dVar29 + (double)fVar25);
  log_value("total",uVar12);
  return uVar12 & 0xff;
}

