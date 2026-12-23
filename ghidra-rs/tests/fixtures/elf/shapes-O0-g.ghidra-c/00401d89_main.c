
int main(int argc,char **argv)

{
  long lVar1;
  point a;
  point b;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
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
  char *name;
  longlong lVar23;
  longlong lVar24;
  ulonglong uVar25;
  long in_FS_OFFSET;
  float fVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  char **argv_local;
  int argc_local;
  flags f;
  int i;
  int total;
  node *head;
  point p;
  point q;
  rect r;
  int pairs [5];
  char buf [32];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  r.lo.x = 0;
  r.lo.y = 0;
  r.hi.x = 4;
  r.hi.y = 3;
  f._1_1_ = 0;
  f.mode = 2;
  f.ready = 1;
  f.count = 3;
  f.rest = 0;
  pairs[0] = 1;
  pairs[1] = 4;
  pairs[2] = 9;
  pairs[3] = 0x10;
  pairs[4] = 0x19;
  b.y = argc + 1;
  b.x = 5;
  a.y = 2;
  a.x = argc;
  iVar2 = point_dist2(a,b);
  iVar3 = rect_area(&r);
  rect_grow(&r,argc);
  iVar4 = rect_area(&r);
  uVar5 = union_swap(0x11223344);
  fVar26 = union_float_bits(0x3f800000);
  dVar28 = catalog_total();
  if (argc < 2) {
    name = "nut";
  }
  else {
    name = argv[1];
  }
  iVar6 = catalog_find(name);
  iVar7 = count_chars("mississippi",'s');
  copy_upper(buf,"shapes");
  iVar8 = str_hash(buf);
  dVar29 = lerp(1.0,5.0,0.25);
  fVar27 = scale_f(1.5,argc);
  dVar30 = poly((double)argc);
  iVar9 = float_to_int_clamped((double)argc * 400.5);
  uVar10 = flags_pack(1,5,argc);
  iVar11 = flags_bump(&f);
  iVar12 = sum_all(4,1,2,3,(ulong)(uint)argc);
  iVar13 = find_pair(pairs,5,0x19);
  iVar14 = nested_switch(argc,1);
  iVar15 = goto_retry(argc * 0x14);
  iVar16 = dispatch(argc % 3,6,7);
  head = (node *)0x0;
  for (i = 0; i <= argc + 2; i = i + 1) {
    head = list_push(head,i * i);
  }
  iVar17 = list_sum(head);
  list_free(head);
  iVar18 = fib(argc + 8);
  lVar23 = mul64(g_big,(long)argc);
  lVar24 = div64(g_big,(long)argc);
  uVar25 = mod64(g_big,1000);
  iVar19 = shifts(argc * -0x40,0x80000000,argc);
  iVar20 = next_id();
  iVar21 = next_id();
  iVar22 = table_lookup(argc);
  uVar5 = iVar3 + iVar2 + iVar4 + (int)fVar26 + uVar5 + iVar6 + (int)dVar28 + iVar7 + iVar8 +
          (int)(dVar30 + (double)fVar27 + dVar29) + iVar9 + iVar11 + uVar10 + iVar12 +
          iVar15 + iVar13 + iVar14 + iVar16 + iVar17 + iVar18 +
          (int)uVar25 + (int)lVar23 + (int)lVar24 + iVar19 + g_counter + iVar20 + iVar21 + iVar22;
  log_value("total",uVar5);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5 & 0xff;
}

