
/* WARNING: Unknown calling convention */

int main(int argc,char **argv)

{
  point b;
  longlong a;
  int iVar1;
  int iVar2;
  char *name;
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
  uint uVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  node *head;
  longlong lVar22;
  longlong lVar23;
  unsigned_long_long uVar24;
  float fVar25;
  float fVar26;
  double dVar27;
  double dVar28;
  double dVar29;
  point a_00;
  char buf [32];
  rect r;
  flags f;
  
                    /* Unresolved local var: point p@[???]
                       Unresolved local var: point q@[???]
                       Unresolved local var: int total@[???]
                       Unresolved local var: node * head@[???]
                       Unresolved local var: int[5] pairs@[???] */
  r.hi.y = 3;
  r.hi.x = 4;
  r.lo.y = 0;
  r.lo.x = 0;
  f = (flags)0x35;
  iVar1 = rect_area((rect *)&DAT_000103d0);
  rect_grow(&r,argc);
  iVar2 = rect_area(&r);
  dVar27 = catalog_total();
  if (argc < 2) {
    name = "nut";
  }
  else {
    name = argv[1];
  }
  iVar3 = catalog_find(name);
  iVar4 = count_chars("mississippi",'s');
  copy_upper(buf,"shapes");
  iVar5 = str_hash(buf);
  iVar6 = flags_bump(&f);
  iVar7 = sum_all(4,1,2,3,argc);
  iVar8 = find_pair((int *)&DAT_00010478,5,0x19);
  iVar9 = goto_retry(argc * 0x14);
  iVar10 = dispatch(argc % 3,6,7);
  head = (node *)0x0;
                    /* Unresolved local var: int i@[???] */
  if (-3 < argc) {
    iVar11 = argc + 2;
    iVar21 = 0;
    if (iVar11 < 1) {
      iVar11 = 0;
    }
    head = (node *)0x0;
    do {
      head = list_push(head,iVar21 * iVar21);
      iVar21 = iVar21 + 1;
    } while (iVar11 + 1 != iVar21);
  }
  iVar11 = nested_switch(argc,1);
  uVar12 = flags_pack(1,5,argc);
  iVar21 = float_to_int_clamped((double)argc * 400.5);
  dVar28 = poly((double)argc);
  fVar25 = scale_f(1.5,argc);
  dVar29 = lerp(1.0,5.0,0.25);
  fVar26 = union_float_bits(0x3f800000);
  uVar13 = union_swap(0x11223344);
  a_00.y = 2;
  a_00.x = argc;
  b.y = argc + 1;
  b.x = 5;
  iVar14 = point_dist2(a_00,b);
  iVar15 = list_sum(head);
  list_free(head);
  iVar16 = fib(argc + 8);
  a = g_big;
  lVar22 = mul64(g_big,(longlong)argc);
  lVar23 = div64(a,(longlong)argc);
  uVar24 = mod64(a,1000);
  iVar17 = shifts(argc * -0x40,0x80000000,argc);
  iVar18 = next_id();
  iVar19 = next_id();
  iVar20 = table_lookup(argc);
  uVar12 = iVar7 + iVar8 + iVar9 + iVar10 + iVar11 + uVar12 + iVar21 +
           iVar2 + iVar1 + iVar3 + iVar4 + iVar5 + iVar6 + (int)dVar27 + uVar13 + iVar14 +
           (int)fVar26 + iVar15 + iVar16 + iVar17 + iVar18 + (int)uVar24 + (int)lVar23 + (int)lVar22
           + iVar19 + iVar20 + (int)(dVar29 + (double)fVar25 + dVar28) + g_counter;
  log_value("total",uVar12);
  return uVar12 & 0xff;
}

